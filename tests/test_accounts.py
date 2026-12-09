import time

import pytest
from fastapi.testclient import TestClient

from app import auth, config, db, main, verification

PASSWORD = "correct horse battery"


@pytest.fixture
def client(fresh_db):
    # Rate limits live in the database, so each test's fresh database starts them at zero.
    with TestClient(main.app, base_url="https://testserver") as c:
        yield c


def signup(client, email="a@example.com", password=PASSWORD, accept=True):
    return client.post("/api/auth/signup", json={"email": email, "password": password, "accept_terms": accept})


def test_password_hashing():
    stored = auth.hash_password("hunter2hunter2")
    assert stored.startswith("scrypt$") and "hunter2" not in stored
    assert auth.verify_password("hunter2hunter2", stored)
    assert not auth.verify_password("wrong", stored)
    assert not auth.verify_password("x", "garbage")


def test_signup_sets_secure_session_cookie(client):
    res = signup(client, "  A@Example.com ")
    assert res.status_code == 200
    assert res.json()["user"]["email"] == "a@example.com"
    cookie = res.headers["set-cookie"].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=lax" in cookie
    assert client.get("/api/auth/me").json()["user"]["email"] == "a@example.com"


def test_signup_validation(client):
    assert signup(client, "not-an-email").status_code == 400
    assert signup(client, password="short").status_code == 400
    assert signup(client, accept=False).status_code == 400  # terms must be accepted
    assert signup(client).status_code == 200
    assert signup(client).status_code == 409


def test_signup_records_accepted_terms(client):
    signup(client)
    user = db.get_user_by_email("a@example.com")
    assert user["terms_version"] == config.TERMS_VERSION
    assert user["terms_accepted_at"] > 0


def test_login_logout(client):
    signup(client)
    client.post("/api/auth/logout")
    assert client.get("/api/auth/me").json()["user"] is None
    assert client.post("/api/auth/login", json={"email": "a@example.com", "password": "wrong password"}).status_code == 401
    assert client.post("/api/auth/login", json={"email": "nobody@example.com", "password": PASSWORD}).status_code == 401
    assert client.post("/api/auth/login", json={"email": "A@example.com", "password": PASSWORD}).status_code == 200
    assert client.get("/api/auth/me").json()["user"]["email"] == "a@example.com"


def test_endpoints_require_login(client):
    assert client.get("/api/scans").status_code == 401
    assert client.get("/api/domains").status_code == 401
    assert client.post("/api/scans", json={"url": "example.com"}).status_code == 401
    assert client.post("/api/deps", json={"filename": "requirements.txt", "content": "x==1"}).status_code == 401


def test_users_only_see_their_own_scans(client):
    signup(client, "alice@example.com")
    alice = db.get_user_by_email("alice@example.com")["id"]
    scan_id = db.create_scan(alice, "deps", "requirements.txt")
    db.update_scan(scan_id, "done", result={"grade": "B", "score": 85, "summary": {"high": 1}})
    listed = client.get("/api/scans").json()["scans"]
    assert [(s["id"], s["grade"], s["summary"]) for s in listed] == [(scan_id, "B", {"high": 1})]

    client.post("/api/auth/logout")
    signup(client, "bob@example.com")
    assert client.get("/api/scans").json()["scans"] == []
    assert client.get(f"/api/scans/{scan_id}").status_code == 404
    assert client.delete(f"/api/scans/{scan_id}").status_code == 404
    assert db.get_scan(scan_id, alice) is not None


def test_verification_is_per_account(client):
    signup(client, "alice@example.com")
    alice_token = client.post("/api/verify/instructions", json={"url": "example.com"}).json()["token"]
    alice = db.get_user_by_email("alice@example.com")["id"]
    db.mark_verified(alice, "example.com", "dns")
    assert [d["host"] for d in client.get("/api/domains").json()["domains"]] == ["example.com"]

    client.post("/api/auth/logout")
    signup(client, "bob@example.com")
    bob_info = client.post("/api/verify/instructions", json={"url": "example.com"}).json()
    assert bob_info["verified"] is False
    assert bob_info["token"] != alice_token
    assert client.post("/api/scans", json={"url": "example.com"}).status_code == 403
    assert client.get("/api/domains").json()["domains"] == []


def test_remove_domain(client):
    signup(client)
    user = db.get_user_by_email("a@example.com")["id"]
    db.mark_verified(user, "example.com", "file")
    assert client.delete("/api/domains/example.com").status_code == 200
    assert client.delete("/api/domains/example.com").status_code == 404
    assert not db.is_verified(user, "example.com")


def test_cross_site_post_blocked(client):
    signup(client)
    res = client.post("/api/scans", json={"url": "example.com"}, headers={"Origin": "https://evil.example"})
    assert res.status_code == 403 and res.json()["detail"] == "Cross-site request blocked."
    res = client.post("/api/auth/logout", headers={"Sec-Fetch-Site": "cross-site"})
    assert res.status_code == 403


def test_change_password_signs_out_other_sessions(client):
    signup(client)
    other = TestClient(main.app, base_url="https://testserver")
    assert other.post("/api/auth/login", json={"email": "a@example.com", "password": PASSWORD}).status_code == 200

    bad = client.post("/api/account/password", json={"current_password": "nope", "new_password": "new password 123"})
    assert bad.status_code == 400
    ok = client.post("/api/account/password", json={"current_password": PASSWORD, "new_password": "new password 123"})
    assert ok.status_code == 200
    assert client.get("/api/auth/me").json()["user"] is not None
    assert other.get("/api/auth/me").json()["user"] is None


def test_delete_account_removes_data(client):
    signup(client)
    user = db.get_user_by_email("a@example.com")["id"]
    scan_id = db.create_scan(user, "deps", "package.json")
    assert client.post("/api/account/delete", json={"password": "wrong"}).status_code == 400
    assert client.post("/api/account/delete", json={"password": PASSWORD}).status_code == 200
    assert db.get_user(user) is None
    assert db.get_scan(scan_id, user) is None
    assert client.get("/api/auth/me").json()["user"] is None


def test_tokens_differ_per_user_and_host():
    assert verification.token_for(1, "a.com") != verification.token_for(2, "a.com")
    assert verification.token_for(1, "a.com") != verification.token_for(1, "b.com")


# --- password reset ---

def test_password_reset_flow(client, monkeypatch):
    sent = {}

    async def fake_send(to, subject, body):
        sent.update(to=to, body=body)
        return True
    monkeypatch.setattr(main.mailer, "send", fake_send)

    signup(client)
    client.post("/api/auth/logout")
    res = client.post("/api/auth/forgot", json={"email": "a@example.com"})
    assert res.status_code == 200 and "If that email has an account" in res.json()["message"]
    token = sent["body"].split("#reset=")[1].split()[0]

    assert client.post("/api/auth/reset", json={"token": token, "password": "short"}).status_code == 400
    ok = client.post("/api/auth/reset", json={"token": token, "password": "a brand new password"})
    assert ok.status_code == 200
    assert client.get("/api/auth/me").json()["user"]["email"] == "a@example.com"

    # the link works only once, and the old password no longer does
    assert client.post("/api/auth/reset", json={"token": token, "password": "another password!"}).status_code == 400
    client.post("/api/auth/logout")
    assert client.post("/api/auth/login", json={"email": "a@example.com", "password": PASSWORD}).status_code == 401
    assert client.post("/api/auth/login",
                       json={"email": "a@example.com", "password": "a brand new password"}).status_code == 200


def test_forgot_password_hides_whether_the_email_exists(client, monkeypatch):
    calls = []

    async def fake_send(to, subject, body):
        calls.append(to)
        return True
    monkeypatch.setattr(main.mailer, "send", fake_send)
    known = client.post("/api/auth/forgot", json={"email": "nobody@example.com"})
    assert known.status_code == 200 and calls == []


def test_reset_signs_out_other_sessions(client, monkeypatch):
    sent = {}

    async def fake_send(to, subject, body):
        sent["body"] = body
        return True
    monkeypatch.setattr(main.mailer, "send", fake_send)
    signup(client)
    other = TestClient(main.app, base_url="https://testserver")
    other.post("/api/auth/login", json={"email": "a@example.com", "password": PASSWORD})
    client.post("/api/auth/forgot", json={"email": "a@example.com"})
    token = sent["body"].split("#reset=")[1].split()[0]
    client.post("/api/auth/reset", json={"token": token, "password": "yet another password"})
    assert other.get("/api/auth/me").json()["user"] is None


# --- privacy: export and retention ---

def test_export_contains_everything_and_needs_login(client):
    assert client.get("/api/account/export").status_code == 401
    signup(client)
    user = db.get_user_by_email("a@example.com")["id"]
    db.mark_verified(user, "example.com", "dns")
    scan_id = db.create_scan(user, "code", "app.zip", attested=True)
    db.update_scan(scan_id, "done", result={"grade": "A", "score": 95, "summary": {}})
    res = client.get("/api/account/export")
    assert res.headers["content-disposition"].startswith("attachment")
    data = res.json()
    assert data["account"]["email"] == "a@example.com"
    assert [d["host"] for d in data["verified_domains"]] == ["example.com"]
    assert data["scans"][0]["attested"] == 1 and data["scans"][0]["result"]["grade"] == "A"


def test_retention_deletes_old_reports_but_never_a_scan_in_progress(client):
    signup(client)
    user = db.get_user_by_email("a@example.com")["id"]

    def scan(status, age_seconds):
        scan_id = db.create_scan(user, "site", f"{status}-{age_seconds}.example.com")
        if status != "queued":
            db.update_scan(scan_id, status, result={"grade": "B", "score": 85, "summary": {}})
        db._execute("UPDATE scans SET created_at=? WHERE id=?", (time.time() - age_seconds, scan_id))
        return scan_id

    old_report = scan("done", 200 * 86400)          # past retention: deleted
    old_orphan = scan("running", 200 * 86400)       # stuck for months: an orphan, so deleted too
    stuck = scan("running", 20 * 60)                 # stuck past any real scan time: marked failed
    in_progress = scan("running", 30)                # genuinely running right now: untouched
    recent = scan("done", 3600)

    assert db.purge_expired(90) == 2
    remaining = {s["id"]: s for s in db.list_scans(user)}
    assert set(remaining) == {stuck, in_progress, recent}
    assert remaining[in_progress]["status"] == "running"
    assert remaining[stuck]["status"] == "failed" and "interrupted" in remaining[stuck]["error"]
    assert old_report not in remaining and old_orphan not in remaining


def test_retention_disabled_keeps_everything(client):
    signup(client)
    user = db.get_user_by_email("a@example.com")["id"]
    scan_id = db.create_scan(user, "site", "old.example.com")
    db.update_scan(scan_id, "done", result={"grade": "C", "score": 70, "summary": {}})
    db._execute("UPDATE scans SET created_at=? WHERE id=?", (time.time() - 999 * 86400, scan_id))
    assert db.purge_expired(0) == 0
    assert len(db.list_scans(user)) == 1


# --- public pages ---

@pytest.mark.parametrize("slug", ["terms", "privacy", "acceptable-use", "security-policy"])
def test_legal_pages_render(client, slug):
    res = client.get(f"/{slug}")
    assert res.status_code == 200 and "text/html" in res.headers["content-type"]
    assert config.APP_NAME in res.text
    assert "<script" not in res.text  # legal text is never executable


def test_unknown_page_is_404(client):
    assert client.get("/not-a-page").status_code == 404


def test_health_robots_security_and_sitemap(client):
    assert client.get("/healthz").json()["status"] == "ok"
    assert "Disallow: /api/" in client.get("/robots.txt").text
    security = client.get("/.well-known/security.txt").text
    assert security.startswith("Contact: mailto:") and "Expires:" in security
    assert "<urlset" in client.get("/sitemap.xml").text


def test_code_scan_requires_ownership_attestation(client):
    signup(client)
    res = client.post("/api/code?filename=app.zip", content=b"PK\x03\x04")
    assert res.status_code == 400 and "own this code" in res.json()["detail"]


def test_production_config_check_flags_unsafe_settings(monkeypatch):
    monkeypatch.setattr(config, "IS_PRODUCTION", True)
    monkeypatch.setattr(config, "ALLOW_PRIVATE_TARGETS", True)
    monkeypatch.setattr(config, "PUBLIC_URL", "http://example.com")
    problems = " ".join(config.startup_problems())
    assert "ALLOW_PRIVATE_TARGETS" in problems
    assert "https" in problems
    assert "placeholder" in problems
