"""Storage for users, sessions, scans, verified domains and rate limits.

Two backends behind one interface:

  * SQLite (default) for local development, tests and the Docker image, where the data folder
    sits on a persistent disk.
  * Postgres when DATABASE_URL is set. Serverless hosts such as Vercel need this: their
    filesystem is read-only, and each instance gets its own throwaway /tmp, so a SQLite file
    would vanish between requests.

Queries are written once, in the subset both engines understand: `?` placeholders (rewritten to
`%s` for Postgres), `ON CONFLICT ... DO UPDATE` instead of SQLite's `INSERT OR REPLACE`, and
`RETURNING` instead of `lastrowid`.
"""

import json
import sqlite3
import threading
import time
import uuid

from . import config

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # only needed when DATABASE_URL is set
    psycopg = None

# {pk}: auto-incrementing primary key. {real}: a float wide enough for Unix timestamps
# (Postgres REAL is 4 bytes, which would round today's time to the nearest few minutes).
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id {pk},
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at {real} NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at {real} NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at {real} NOT NULL,
    grade TEXT,
    score INTEGER,
    summary TEXT,
    result TEXT,
    error TEXT
);
CREATE INDEX IF NOT EXISTS scans_by_user ON scans (user_id, created_at DESC);
CREATE TABLE IF NOT EXISTS verified_domains (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    host TEXT NOT NULL,
    method TEXT NOT NULL,
    verified_at {real} NOT NULL,
    PRIMARY KEY (user_id, host)
);
CREATE TABLE IF NOT EXISTS password_resets (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at {real} NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS rate_hits (
    bucket TEXT NOT NULL,
    at {real} NOT NULL
);
CREATE INDEX IF NOT EXISTS rate_hits_lookup ON rate_hits (bucket, at)
"""

TYPES = {
    "sqlite": {"pk": "INTEGER PRIMARY KEY AUTOINCREMENT", "real": "REAL"},
    "postgres": {"pk": "INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY", "real": "DOUBLE PRECISION"},
}

# Columns added after the first release; created on startup if an older database lacks them.
MIGRATIONS = {
    "users": {"terms_version": "TEXT", "terms_accepted_at": "{real}"},
    "scans": {"attested": "INTEGER NOT NULL DEFAULT 0"},
}

# No scan can legitimately run this long, so one still "running" after it was orphaned:
# its server stopped, or a serverless instance was recycled mid-scan.
STALE_SCAN_SECONDS = 15 * 60

_lock = threading.RLock()
_conn = None
_kind: str | None = None  # "sqlite" or "postgres"

_INTEGRITY_ERRORS: tuple = (sqlite3.IntegrityError,)
_DISCONNECT_ERRORS: tuple = ()
if psycopg is not None:
    _INTEGRITY_ERRORS += (psycopg.IntegrityError,)
    _DISCONNECT_ERRORS = (psycopg.OperationalError, psycopg.InterfaceError)


def backend() -> str:
    """Which engine is in use: "sqlite" or "postgres"."""
    return _kind or ("postgres" if config.DATABASE_URL else "sqlite")


# --- connection handling ---

def _close() -> None:
    global _conn
    if _conn is not None:
        try:
            _conn.close()
        except Exception:
            pass
    _conn = None


def _connect() -> None:
    global _conn, _kind
    if config.DATABASE_URL:
        if psycopg is None:
            raise RuntimeError("DATABASE_URL is set but psycopg isn't installed: pip install 'psycopg[binary]'")
        # autocommit: every statement stands alone, as the SQLite path commits after each one.
        # prepare_threshold=None: connection poolers (Neon's included) can't track prepared statements.
        _conn = psycopg.connect(config.DATABASE_URL, autocommit=True, row_factory=dict_row,
                                prepare_threshold=None, connect_timeout=10)
        _kind = "postgres"
    else:
        config.DATA_DIR.mkdir(parents=True, exist_ok=True)
        _conn = sqlite3.connect(config.DB_PATH, check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.execute("PRAGMA foreign_keys = ON")
        _conn.execute("PRAGMA journal_mode = WAL")  # lets several server workers share the file
        _conn.execute("PRAGMA busy_timeout = 5000")
        _kind = "sqlite"


def init() -> None:
    """(Re)connect and create the schema. Safe to run repeatedly, and on every cold start."""
    with _lock:
        _close()
        _connect()
        types = TYPES[_kind]
        for statement in SCHEMA.format(**types).split(";"):
            if statement.strip():
                _conn.execute(statement)
        for table, columns in MIGRATIONS.items():
            existing = set()
            if _kind == "sqlite":
                existing = {row["name"] for row in _conn.execute(f"PRAGMA table_info({table})")}
            for column, definition in columns.items():
                definition = definition.format(**types)
                if _kind == "postgres":
                    _conn.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {definition}")
                elif column not in existing:
                    _conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
        if _kind == "sqlite":
            # One host owns this file, and nothing can be mid-scan while it starts up.
            _conn.execute("UPDATE scans SET status='failed', error='The server restarted during this scan. "
                          "Please run it again.' WHERE status IN ('queued','running')")
            _conn.commit()
    # A shared Postgres may have other instances mid-scan right now, so only clear true orphans.
    purge_expired(config.RETENTION_DAYS)


def _ensure() -> None:
    if _conn is None or (_kind == "postgres" and (_conn.closed or _conn.broken)):
        if _conn is None:
            init()
        else:
            _close()
            _connect()


def _sql(sql: str) -> str:
    return sql.replace("?", "%s") if _kind == "postgres" else sql


def _run(work):
    """Run work() under the lock; if a Postgres connection dropped between requests, reconnect once."""
    with _lock:
        _ensure()
        try:
            return work()
        except _DISCONNECT_ERRORS:
            _close()
            _connect()
            return work()


def _execute(sql: str, params: tuple = ()) -> int:
    """Run a write. Returns the number of rows affected."""
    def work():
        cur = _conn.execute(_sql(sql), params)
        if _kind == "sqlite":
            _conn.commit()
        return cur.rowcount
    return _run(work)


def _one(sql: str, params: tuple = (), *, write: bool = False) -> dict | None:
    """Fetch one row. write=True for INSERT/UPDATE ... RETURNING, which must also commit."""
    def work():
        try:
            rows = _conn.execute(_sql(sql), params).fetchall()
        except Exception:
            if _kind == "sqlite" and write:
                _conn.rollback()
            raise
        if _kind == "sqlite" and write:
            _conn.commit()
        return dict(rows[0]) if rows else None
    return _run(work)


def _all(sql: str, params: tuple = ()) -> list[dict]:
    return _run(lambda: [dict(row) for row in _conn.execute(_sql(sql), params).fetchall()])


# --- users & sessions ---

def create_user(email: str, password_hash: str, terms_version: str) -> int | None:
    """Returns the new user's id, or None if the email is taken. Records which Terms they accepted, and when."""
    now = time.time()
    try:
        row = _one("INSERT INTO users (email, password_hash, created_at, terms_version, terms_accepted_at) "
                   "VALUES (?, ?, ?, ?, ?) RETURNING id", (email, password_hash, now, terms_version, now), write=True)
    except _INTEGRITY_ERRORS:
        return None
    return row["id"]


def get_user(user_id: int) -> dict | None:
    return _one("SELECT * FROM users WHERE id=?", (user_id,))


def get_user_by_email(email: str) -> dict | None:
    return _one("SELECT * FROM users WHERE email=?", (email,))


def set_password(user_id: int, password_hash: str) -> None:
    _execute("UPDATE users SET password_hash=? WHERE id=?", (password_hash, user_id))


def delete_user(user_id: int) -> None:
    _execute("DELETE FROM users WHERE id=?", (user_id,))  # cascades to sessions, scans, domains


def create_session(token_hash: str, user_id: int, expires_at: float) -> None:
    _execute("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
             (token_hash, user_id, expires_at))


def session_user(token_hash: str) -> dict | None:
    return _one(
        "SELECT users.id, users.email, users.created_at FROM sessions JOIN users ON users.id = sessions.user_id "
        "WHERE sessions.token_hash=? AND sessions.expires_at > ?",
        (token_hash, time.time()),
    )


def delete_session(token_hash: str) -> None:
    _execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))


def delete_user_sessions(user_id: int) -> None:
    _execute("DELETE FROM sessions WHERE user_id=?", (user_id,))


# --- scans ---

def create_scan(user_id: int, kind: str, target: str, attested: bool = False) -> str:
    """`attested` records that the user confirmed they own (or may scan) an uploaded codebase or app."""
    scan_id = uuid.uuid4().hex
    _execute("INSERT INTO scans (id, user_id, kind, target, status, created_at, attested) "
             "VALUES (?, ?, ?, ?, 'queued', ?, ?)", (scan_id, user_id, kind, target, time.time(), int(attested)))
    return scan_id


def update_scan(scan_id: str, status: str, result: dict | None = None, error: str | None = None) -> None:
    result = result or {}
    _execute(
        "UPDATE scans SET status=?, grade=?, score=?, summary=?, result=?, error=? WHERE id=?",
        (status, result.get("grade"), result.get("score"),
         json.dumps(result["summary"]) if "summary" in result else None,
         json.dumps(result) if result else None, error, scan_id),
    )


def get_scan(scan_id: str, user_id: int) -> dict | None:
    scan = _one("SELECT * FROM scans WHERE id=? AND user_id=?", (scan_id, user_id))
    if scan:
        scan["result"] = json.loads(scan["result"]) if scan["result"] else None
        scan["summary"] = json.loads(scan["summary"]) if scan["summary"] else None
    return scan


def list_scans(user_id: int, limit: int = 200) -> list[dict]:
    scans = _all(
        "SELECT id, kind, target, status, created_at, grade, score, summary, error FROM scans "
        "WHERE user_id=? ORDER BY created_at DESC LIMIT ?",
        (user_id, limit),
    )
    for scan in scans:
        scan["summary"] = json.loads(scan["summary"]) if scan["summary"] else None
    return scans


def delete_scan(scan_id: str, user_id: int) -> bool:
    return _execute("DELETE FROM scans WHERE id=? AND user_id=?", (scan_id, user_id)) > 0


def count_recent_scans(user_id: int, seconds: int) -> int:
    row = _one("SELECT COUNT(*) AS n FROM scans WHERE user_id=? AND created_at > ?", (user_id, time.time() - seconds))
    return row["n"]


# --- verified domains ---

def _ttl() -> float:
    return config.VERIFICATION_TTL_DAYS * 86400


def mark_verified(user_id: int, host: str, method: str) -> None:
    _execute("INSERT INTO verified_domains (user_id, host, method, verified_at) VALUES (?, ?, ?, ?) "
             "ON CONFLICT (user_id, host) DO UPDATE SET method = excluded.method, verified_at = excluded.verified_at",
             (user_id, host, method, time.time()))


def is_verified(user_id: int, host: str) -> bool:
    row = _one("SELECT verified_at FROM verified_domains WHERE user_id=? AND host=?", (user_id, host))
    return bool(row) and time.time() - row["verified_at"] < _ttl()


def list_domains(user_id: int) -> list[dict]:
    domains = _all("SELECT host, method, verified_at FROM verified_domains WHERE user_id=? ORDER BY host", (user_id,))
    for domain in domains:
        domain["expires_at"] = domain["verified_at"] + _ttl()
        domain["expired"] = domain["expires_at"] < time.time()
    return domains


def delete_domain(user_id: int, host: str) -> bool:
    return _execute("DELETE FROM verified_domains WHERE user_id=? AND host=?", (user_id, host)) > 0


# --- password resets ---

def create_reset(token_hash: str, user_id: int, expires_at: float) -> None:
    _execute("DELETE FROM password_resets WHERE user_id=?", (user_id,))  # only the newest link works
    _execute("INSERT INTO password_resets (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
             (token_hash, user_id, expires_at))


def consume_reset(token_hash: str) -> int | None:
    """Marks a valid, unused, unexpired token as used and returns its user id.

    One atomic UPDATE, so two simultaneous requests with the same link can't both succeed,
    even when they land on different server instances.
    """
    row = _one("UPDATE password_resets SET used=1 WHERE token_hash=? AND used=0 AND expires_at > ? "
               "RETURNING user_id", (token_hash, time.time()), write=True)
    return row["user_id"] if row else None


# --- rate limiting ---

def rate_limit_hit(bucket: str, limit: int, seconds: int) -> bool:
    """Record a hit for `bucket`. Returns False if it already had `limit` hits in the window.

    Counted in the database, so every server instance shares one count: an in-memory counter
    would give each serverless instance its own fresh allowance.
    """
    now = time.time()
    row = _one("SELECT COUNT(*) AS n FROM rate_hits WHERE bucket=? AND at > ?", (bucket, now - seconds))
    if row["n"] >= limit:
        return False
    _execute("INSERT INTO rate_hits (bucket, at) VALUES (?, ?)", (bucket, now))
    return True


# --- privacy: retention and export ---

def purge_expired(retention_days: int) -> int:
    """Deletes expired sessions, used or expired reset links, old rate-limit records, orphaned scans,
    and reports older than the retention period. Returns how many reports were deleted."""
    now = time.time()
    _execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
    _execute("DELETE FROM password_resets WHERE expires_at < ? OR used=1", (now,))
    _execute("DELETE FROM rate_hits WHERE at < ?", (now - 86400,))
    _execute("UPDATE scans SET status='failed', error='This scan was interrupted. Please run it again.' "
             "WHERE status IN ('queued','running') AND created_at < ?", (now - STALE_SCAN_SECONDS,))
    if retention_days <= 0:
        return 0
    return _execute("DELETE FROM scans WHERE created_at < ? AND status NOT IN ('queued', 'running')",
                    (now - retention_days * 86400,))


def export_user(user_id: int) -> dict:
    user = _one("SELECT email, created_at, terms_version, terms_accepted_at FROM users WHERE id=?", (user_id,))
    domains = _all("SELECT host, method, verified_at FROM verified_domains WHERE user_id=? ORDER BY host", (user_id,))
    scans = _all("SELECT id, kind, target, status, created_at, attested, result, error FROM scans "
                 "WHERE user_id=? ORDER BY created_at DESC", (user_id,))
    for scan in scans:
        scan["result"] = json.loads(scan["result"]) if scan["result"] else None
    return {"account": user, "verified_domains": domains, "scans": scans}
