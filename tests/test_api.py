import os, sys, tempfile
os.environ["DATABASE_PATH"] = tempfile.mktemp(suffix=".db")
os.environ["ADMIN_EMAIL"] = "admin@example.com"; os.environ["ADMIN_PASSWORD"] = "Admin123!"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient
from app.main import app, init_db
init_db(); c = TestClient(app)
def auth(t): return {"Authorization": f"Bearer {t}"}
def signup(email="student@example.com"):
    import re
    from app import main as _m
    sent = {}
    orig = _m.send_email
    _m.send_email = lambda to, subj, body, html=None: sent.update(body=body) or True
    try:
        r = c.post("/api/auth/signup", json={"name":"Test Student","email":email,"password":"Pass123!"})
        assert r.status_code == 200, r.text
        if r.json().get("needs_verification"):
            code = re.search(r"\b(\d{6})\b", sent["body"]).group(1)
            v = c.post("/api/auth/verify", json={"email": email, "code": code})
            assert v.status_code == 200, v.text
            assert "token" not in v.json() and v.json()["requires_login"] is True  # no direct dashboard
            lr = c.post("/api/auth/login", json={"email": email, "password": "Pass123!"})
            assert lr.status_code == 200, lr.text; return lr.json()["token"]
        return r.json()["token"]
    finally:
        _m.send_email = orig
def admin_token():
    r = c.post("/api/auth/login", json={"email":"admin@example.com","password":"Admin123!"})
    assert r.status_code == 200, r.text; return r.json()["token"]

def test_health(): assert c.get("/api/health").json()["status"] == "ok"
def test_signup_login_me():
    t = signup(); assert c.get("/api/me", headers=auth(t)).json()["email"] == "student@example.com"
    assert c.post("/api/auth/login", json={"email":"student@example.com","password":"Pass123!"}).status_code == 200
    assert c.post("/api/auth/login", json={"email":"student@example.com","password":"wrong"}).status_code == 401
def test_duplicate_signup(): assert c.post("/api/auth/signup", json={"name":"X Y","email":"student@example.com","password":"Pass123!"}).status_code == 409
def test_courses_seeded():
    rows = c.get("/api/courses").json(); assert rows[0]["slug"] == "ccna-complete" and rows[0]["price_usd"] == 50
    d = c.get("/api/courses/ccna-complete").json(); assert len(d["lessons"]) == 12 and d["enrolled"] is False
def test_enrollment_flow_and_certificate():
    t = signup("flow@example.com")
    assert c.post("/api/courses/ccna-complete/enroll", headers=auth(t)).json()["status"] == "pending"
    # locked before approval
    assert c.post("/api/lessons/1/complete", headers=auth(t)).status_code == 403
    at = admin_token()
    eid = [e for e in c.get("/api/admin/enrollments", headers=auth(at)).json() if e["email"]=="flow@example.com"][0]["id"]
    assert c.post(f"/api/admin/enrollments/{eid}", json={"status":"approved"}, headers=auth(at)).status_code == 200
    assert c.get("/api/courses/ccna-complete", headers=auth(t)).json()["enrolled"] is True
    for lid in range(1, 13): assert c.post(f"/api/lessons/{lid}/complete", headers=auth(t)).status_code == 200
    dash = c.get("/api/me/dashboard", headers=auth(t)).json(); assert dash["courses"][0]["percent"] == 100
    cert = c.get("/api/me/certificate/ccna-complete", headers=auth(t))
    assert cert.status_code == 200 and "Certificate of Completion" in cert.text
def test_admin_only():
    t = signup("plain@example.com")
    assert c.get("/api/admin/enrollments", headers=auth(t)).status_code == 403
def test_contact_newsletter():
    assert c.post("/api/contact", json={"name":"A","email":"a@example.com","subject":"Hi","body":"Hello Zohaib"}).status_code == 200
    assert c.post("/api/newsletter", json={"email":"n@example.com"}).status_code == 200
    assert c.post("/api/newsletter", json={"email":"n@example.com"}).status_code == 200
def test_reviews_moderated():
    t = signup("rev@example.com")
    assert c.post("/api/reviews", json={"rating":5,"body":"Best CCNA course"}, headers=auth(t)).status_code == 200
    assert all("Best CCNA" not in r["body"] for r in c.get("/api/reviews").json())
    at = admin_token()
    # approve via admin endpoint (id lookup through rejection-safe path: try ids)
    for rid in range(1, 5):
        if c.post(f"/api/admin/reviews/{rid}", json={"status":"approved"}, headers=auth(at)).status_code == 200: break
    assert any("Best CCNA" in r["body"] for r in c.get("/api/reviews").json())
def test_scan_ssrf_blocked():
    for url in ["http://127.0.0.1/admin","http://localhost:8000","http://192.168.1.1","http://10.0.0.5","file:///etc/passwd"]:
        r = c.post("/api/scan", json={"url": url}); assert r.status_code == 400, (url, r.text)
def test_scan_rate_limit():
    codes = [c.post("/api/scan", json={"url":"http://127.0.0.1"}).status_code for _ in range(8)]
    assert 429 in codes
def test_scan_findings_have_damage_attacks_defense_benefit():
    # Scan-report rule: every finding explains harm, attacks, defense, benefit.
    from shellhunt.frontend import FetchResult, scan_url
    def fake(url):
        return FetchResult(url=url, final_url=url, status=200,
            headers={"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"},
            body="<html><body>hi</body></html>",
            redirect_chain=[{"url": url, "status": 200}])
    report = scan_url("https://example.com", fetcher=fake,
                      tls_checker=lambda u: {"days_left": 90, "protocol": "TLSv1.3",
                                             "issuer": "X", "expires": "soon"},
                      fetch_external_scripts=False)
    assert report["findings"]
    for f in report["findings"]:
        assert f["impact"] and f["attacks"] and f["defense"] and f["benefit"], f
    csp = [f for f in report["findings"] if "unsafe-inline" in f["title"]][0]
    assert "XSS" in " ".join(csp["attacks"]) or "Cross-Site" in " ".join(csp["attacks"])


def test_daily_progress_saved():
    t = signup("daily@example.com")
    c.post("/api/courses/ccna-complete/enroll", headers=auth(t))
    at = admin_token()
    eid = [e for e in c.get("/api/admin/enrollments", headers=auth(at)).json() if e["email"]=="daily@example.com"][0]["id"]
    c.post(f"/api/admin/enrollments/{eid}", json={"status":"approved"}, headers=auth(at))
    r = c.post("/api/lessons/1/watch", json={"seconds": 600, "completed": True}, headers=auth(t))
    assert r.status_code == 200 and r.json()["saved"] is True
    d = c.get("/api/me/dashboard", headers=auth(t)).json()
    assert d["today"]["watch_minutes"] == 10.0 and d["today"]["lessons_completed"] == 1
    assert len(d["daily_activity"]) == 7
    assert d["courses"][0]["lessons"][0]["done"] is True and d["courses"][0]["percent"] == 8

def test_profile_change_password_and_continue():
    t=signup("prof@example.com")
    r=c.patch("/api/me",json={"name":"New Name"},headers=auth(t)); assert r.status_code==200 and r.json()["user"]["name"]=="New Name"
    assert c.post("/api/me/change-password",json={"current_password":"wrong","new_password":"NewPass123!"},headers=auth(t)).status_code==401
    r=c.post("/api/me/change-password",json={"current_password":"Pass123!","new_password":"NewPass123!"},headers=auth(t))
    assert r.status_code==200 and r.json()["token"]
    assert c.get("/api/me",headers=auth(t)).status_code==401  # old token invalidated
    t2=r.json()["token"]; assert c.get("/api/me",headers=auth(t2)).status_code==200
    d=c.get("/api/me/dashboard",headers=auth(t2)).json()
    assert "continue_learning" in d and "announcements" in d and "streak_days" in d

def test_unverified_signup_no_overwrite_and_code_lockout():
    import re
    from app import main as _m
    sent={}; orig=_m.send_email
    _m.send_email=lambda to,subj,body,html=None: sent.update(body=body) or True
    try:
        assert c.post("/api/auth/signup",json={"name":"Victim","email":"victim@example.com","password":"Pass123!"}).status_code==200
        code=re.search(r"\b(\d{6})\b",sent["body"]).group(1)
        # attacker re-signup with different password must not overwrite
        assert c.post("/api/auth/signup",json={"name":"Attacker","email":"victim@example.com","password":"Hack123!"}).status_code==200
        code2=re.search(r"\b(\d{6})\b",sent["body"]).group(1)
        for _ in range(5):
            assert c.post("/api/auth/verify",json={"email":"victim@example.com","code":"000000" if code2!="000000" else "111111"}).status_code in (400,429)
        assert c.post("/api/auth/verify",json={"email":"victim@example.com","code":code2}).status_code==429
    finally: _m.send_email=orig

def test_security_cache_pagination_headers():
    r = c.get("/api/courses")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "max-age=60" in r.headers["cache-control"]
    t = signup("hdr@example.com")
    r = c.get("/api/me/dashboard", headers=auth(t))
    assert r.headers["cache-control"] == "no-store"
    assert isinstance(c.get("/api/reviews?limit=1&offset=0").json(), list)
    at = admin_token()
    assert isinstance(c.get("/api/admin/messages?limit=1", headers=auth(at)).json(), list)

def test_avatar_upload_style_remove_and_validation():
    import base64
    t = signup("avatar@example.com")
    # 1x1 PNG
    png = base64.b64encode(bytes.fromhex(
        "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
        "0000000a49444154789c6360000000020001e221bc330000000049454e44ae426082")).decode()
    r = c.put("/api/me/avatar", headers=auth(t), json={"image": "data:image/png;base64," + png})
    assert r.status_code == 200 and r.json()["user"]["avatar"].startswith("data:image/png"), r.text
    assert c.get("/api/me/dashboard", headers=auth(t)).json()["user"]["avatar"]
    # wrong file type / fake image rejected
    assert c.put("/api/me/avatar", headers=auth(t), json={"image": "data:image/png;base64," + base64.b64encode(b"not an image").decode()}).status_code == 400
    assert c.put("/api/me/avatar", headers=auth(t), json={"image": "data:text/plain;base64,aGk="}).status_code == 400
    # too large rejected (valid PNG magic + padding > 180KB)
    big = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * 200_000).decode()
    assert c.put("/api/me/avatar", headers=auth(t), json={"image": "data:image/png;base64," + big}).status_code == 413
    # ready-made style, then remove
    r = c.put("/api/me/avatar", headers=auth(t), json={"style": "icon-shield"})
    assert r.status_code == 200 and r.json()["user"]["avatar_style"] == "icon-shield" and not r.json()["user"]["avatar"]
    assert c.put("/api/me/avatar", headers=auth(t), json={"style": "hacker"}).status_code == 400
    r = c.delete("/api/me/avatar", headers=auth(t))
    assert r.status_code == 200 and not r.json()["user"]["avatar"] and not r.json()["user"]["avatar_style"]
    assert c.put("/api/me/avatar", json={"style": "neon-blue"}).status_code == 401

def test_siteguard_evaluate_levels_and_alert_text():
    from app.main import siteguard_evaluate
    ok = siteguard_evaluate("https://example.com", fetch=lambda u: 200,
                            ssl_check=lambda h: 90, domain_check=lambda h: 300)
    assert ok["level"] == "ok" and ok["up"] is True and "All checks passed" in ok["alert_text"]
    warn = siteguard_evaluate("https://example.com", fetch=lambda u: 200,
                              ssl_check=lambda h: 10, domain_check=lambda h: 20)
    assert warn["level"] == "warning" and "SSL" in warn["alert_text"] and "Domain" in warn["alert_text"]
    crit = siteguard_evaluate("https://example.com", fetch=lambda u: 503,
                              ssl_check=lambda h: -1, domain_check=lambda h: None)
    assert crit["level"] == "critical" and "EXPIRED" in crit["alert_text"]

def test_siteguard_endpoints_register_run_due(monkeypatch=None):
    from app import main as _m
    _m._siteguard_sites.clear()
    orig = _m.siteguard_evaluate
    orig_validate = _m.validate_public_url
    _m.validate_public_url = lambda url: url  # sandbox DNS may resolve private
    _m.siteguard_evaluate = lambda url, **kw: {"url": url, "host": "example.com",
        "up": True, "status": 200, "response_ms": 5, "ssl_days_left": 5,
        "domain_days_left": 300, "alerts": ["SSL soon"], "level": "warning",
        "checked_at": 0, "alert_text": "⚠️ SiteGuard — example.com"}
    try:
        r = c.post("/api/siteguard/register", json={"site_url": "https://example.com", "interval_minutes": 60})
        assert r.status_code == 200, r.text
        assert r.json()["free_tier"]["max_sites"] == 25
        sites = c.get("/api/siteguard/sites").json()["sites"]
        assert sites and sites[0]["last_level"] == "warning"
        # not due yet -> nothing checked
        assert c.post("/api/siteguard/run-due").json()["checked"] == []
        # force due -> alert returned
        _m._siteguard_sites["https://example.com"]["last_check"] = 0
        due = c.post("/api/siteguard/run-due").json()
        assert due["checked"][0]["level"] == "warning" and due["alerts"]
    finally:
        _m.siteguard_evaluate = orig
        _m.validate_public_url = orig_validate
        _m._siteguard_sites.clear()
