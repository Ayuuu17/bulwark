"""Behaviour that only matters on serverless hosts such as Vercel.

These run against SQLite by default, and against Postgres too when TEST_DATABASE_URL is set
(see conftest.py), which is what Vercel actually uses.
"""

import time

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from app import config, db, main, osv
from app.ratelimit import RateLimit

PASSWORD = "correct horse battery"


@pytest.fixture
def client(fresh_db):
    with TestClient(main.app, base_url="https://testserver") as c:
        yield c


def signup(client, email="a@example.com"):
    res = client.post("/api/auth/signup", json={"email": email, "password": PASSWORD, "accept_terms": True})
    assert res.status_code == 200, res.text
    return db.get_user_by_email(email)["id"]


# --- scans finish inside the request ---

def test_serverless_scan_is_finished_when_the_request_returns(client, monkeypatch):
    async def no_vulns(packages):
        return {}
    monkeypatch.setattr(osv, "lookup", no_vulns)
    monkeypatch.setattr(config, "SERVERLESS", True)
    signup(client)

    res = client.post("/api/deps", json={"filename": "requirements.txt", "content": "flask==3.0.0\n"})
    assert res.status_code == 202
    # No polling, no waiting: a frozen serverless process could never have finished it later.
    scan = client.get(f"/api/scans/{res.json()['id']}").json()
    assert scan["status"] == "done", scan
    assert scan["result"]["packages_scanned"] == 1


def test_failed_serverless_scan_is_reported_not_lost(client, monkeypatch):
    monkeypatch.setattr(config, "SERVERLESS", True)
    signup(client)
    res = client.post("/api/deps", json={"filename": "Gemfile", "content": "gem 'rails'"})
    scan = client.get(f"/api/scans/{res.json()['id']}").json()
    assert scan["status"] == "failed" and "Unsupported file" in scan["error"]


# --- missing settings: a setup page, not a crash ---

def test_setup_blockers_only_apply_to_serverless(monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.setattr(config, "DATABASE_URL", "")
    monkeypatch.setattr(config, "SERVERLESS", False)
    assert config.setup_blockers() == []
    monkeypatch.setattr(config, "SERVERLESS", True)
    assert config.setup_blockers() == ["DATABASE_URL", "SECRET_KEY"]
    monkeypatch.setattr(config, "DATABASE_URL", "postgresql://example")
    monkeypatch.setenv("SECRET_KEY", "x" * 64)
    assert config.setup_blockers() == []


def test_setup_page_is_served_instead_of_crashing(fresh_db, monkeypatch):
    monkeypatch.setattr(main, "SETUP_BLOCKERS", ["DATABASE_URL", "SECRET_KEY"])
    with TestClient(main.app, base_url="https://testserver") as c:
        page = c.get("/")
        assert page.status_code == 503
        assert "needs two settings" in page.text and "DATABASE_URL" in page.text and "Neon" in page.text
        assert "<script" not in page.text
        api = c.get("/api/config")
        assert api.status_code == 503 and api.json()["missing"] == ["DATABASE_URL", "SECRET_KEY"]
        assert c.get("/healthz").status_code == 503
        assert c.get("/static/styles.css").status_code == 200  # the setup page still gets its styles


def test_no_secret_file_is_written_on_a_serverless_host(tmp_path, monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.setattr(config, "SERVERLESS", True)
    monkeypatch.setattr(config, "DATA_DIR", tmp_path / "data")
    assert config._load_secret() == ""
    assert not (tmp_path / "data").exists()


# --- the daily cleanup job ---

def test_cron_cleanup_requires_the_secret(client, monkeypatch):
    user = signup(client)
    old = db.create_scan(user, "site", "old.example.com")
    db.update_scan(old, "done", result={"grade": "C", "score": 70, "summary": {}})
    db._execute("UPDATE scans SET created_at=? WHERE id=?", (time.time() - 400 * 86400, old))

    monkeypatch.setattr(config, "CRON_SECRET", "")
    assert client.get("/api/cron/retention", headers={"Authorization": "Bearer "}).status_code == 401

    monkeypatch.setattr(config, "CRON_SECRET", "a-long-random-cron-secret")
    assert client.get("/api/cron/retention").status_code == 401
    assert client.get("/api/cron/retention", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert db.get_scan(old, user) is not None  # nothing ran

    ok = client.get("/api/cron/retention", headers={"Authorization": "Bearer a-long-random-cron-secret"})
    assert ok.status_code == 200 and ok.json()["deleted_reports"] == 1
    assert db.get_scan(old, user) is None


# --- client IP behind Vercel's proxy ---

def make_request(headers: dict, client_host="10.0.0.1") -> Request:
    return Request({
        "type": "http", "method": "GET", "path": "/", "query_string": b"", "scheme": "https",
        "server": ("testserver", 443), "client": (client_host, 1234),
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
    })


def test_vercel_client_ip_comes_from_its_header(monkeypatch):
    monkeypatch.setattr(config, "ON_VERCEL", True)
    assert main.client_ip(make_request({"x-real-ip": "203.0.113.7"})) == "203.0.113.7"
    assert main.client_ip(make_request({"x-forwarded-for": "198.51.100.4, 10.0.0.1"})) == "198.51.100.4"
    assert main.client_ip(make_request({})) == "10.0.0.1"


def test_forwarded_headers_are_ignored_off_vercel(monkeypatch):
    # Anywhere Vercel isn't overwriting it, a visitor could set this header to dodge rate limits.
    monkeypatch.setattr(config, "ON_VERCEL", False)
    assert main.client_ip(make_request({"x-real-ip": "203.0.113.7"})) == "10.0.0.1"


# --- rate limits shared through the database ---

def test_rate_limit_is_counted_in_the_database(fresh_db):
    db.init()
    limiter = RateLimit("test", limit=3, seconds=60)
    assert [limiter.hit("203.0.113.7") for _ in range(4)] == [True, True, True, False]
    assert limiter.hit("198.51.100.4")  # a different client has its own allowance
    # A second limiter object — as on another serverless instance — sees the same count.
    assert RateLimit("test", limit=3, seconds=60).hit("203.0.113.7") is False


def test_rate_limit_stores_hashed_ips_not_raw_ones(fresh_db):
    db.init()
    RateLimit("login", limit=5, seconds=60).hit("203.0.113.7")
    buckets = [row["bucket"] for row in db._all("SELECT bucket FROM rate_hits")]
    assert len(buckets) == 1 and "203.0.113.7" not in buckets[0] and buckets[0].startswith("login:")


def test_signup_limit_holds_across_requests(client):
    for n in range(5):
        assert client.post("/api/auth/signup", json={"email": f"u{n}@example.com", "password": PASSWORD,
                                                     "accept_terms": True}).status_code == 200
    blocked = client.post("/api/auth/signup", json={"email": "u9@example.com", "password": PASSWORD,
                                                    "accept_terms": True})
    assert blocked.status_code == 429


# --- storage details that differ between engines ---

def test_timestamps_keep_full_precision(fresh_db):
    # Postgres REAL is 4 bytes and would round today's time to the nearest few minutes.
    db.init()
    before = time.time()
    user_id = db.create_user("t@example.com", "hash", "v1")
    stored = db.get_user(user_id)["created_at"]
    assert abs(stored - before) < 5


def test_duplicate_email_is_rejected_cleanly(fresh_db):
    db.init()
    assert db.create_user("dup@example.com", "hash", "v1") is not None
    assert db.create_user("dup@example.com", "hash", "v1") is None
    assert db.create_user("other@example.com", "hash", "v1") is not None  # the failed insert left no mess


def test_reset_token_works_exactly_once(fresh_db):
    db.init()
    user_id = db.create_user("r@example.com", "hash", "v1")
    db.create_reset("tokenhash", user_id, time.time() + 3600)
    assert db.consume_reset("tokenhash") == user_id
    assert db.consume_reset("tokenhash") is None


@pytest.mark.skipif(not __import__("os").getenv("TEST_DATABASE_URL"),
                    reason="only networked Postgres connections drop; a SQLite file never does")
def test_reconnects_after_the_database_connection_drops(fresh_db):
    db.init()
    db.create_user("c@example.com", "hash", "v1")
    db._conn.close()  # what an idle connection to a hosted Postgres eventually suffers
    assert db.get_user_by_email("c@example.com")["email"] == "c@example.com"
