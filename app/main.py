"""Zohaib Anwar — VIP backend: student portal, courses, contact, reviews, scan demo.
FastAPI + SQLite (zero setup). Payment details stay DM-only: admin approves
enrollment after verifying payment manually (no card handling here)."""
import base64, hashlib, hmac, ipaddress, json, os, re, secrets, socket, sqlite3, sys, time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlparse, urljoin
import urllib.request, urllib.error, ssl
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, EmailStr, Field

DB_PATH = os.getenv("DATABASE_PATH", str(Path(__file__).resolve().parent.parent / "portal.db"))
SECRET = os.getenv("JWT_SECRET", "dev-only-change-me-in-production")
TOKEN_TTL = 7 * 24 * 3600
SHELLHUNT_PATH = os.getenv("SHELLHUNT_PATH", str(Path(__file__).resolve().parents[2] / "github" / "ShellHunt-Pro-v57"))
if SHELLHUNT_PATH not in sys.path: sys.path.insert(0, SHELLHUNT_PATH)

app = FastAPI(title="Zohaib Anwar Portal API", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=[
    "https://zohaibanwar77.github.io", "http://localhost:8000", "http://127.0.0.1:8000"],
    allow_methods=["*"], allow_headers=["*"])

@contextmanager
def db():
    con = sqlite3.connect(DB_PATH); con.row_factory = sqlite3.Row
    try: yield con; con.commit()
    finally: con.close()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, pw TEXT, role TEXT DEFAULT 'student', created REAL);
CREATE TABLE IF NOT EXISTS courses(id INTEGER PRIMARY KEY, slug TEXT UNIQUE, title TEXT, price_usd REAL, weeks TEXT, classes INTEGER, hours TEXT, description TEXT);
CREATE TABLE IF NOT EXISTS lessons(id INTEGER PRIMARY KEY, course_id INTEGER, week TEXT, title TEXT, content_url TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS enrollments(id INTEGER PRIMARY KEY, user_id INTEGER, course_id INTEGER, status TEXT DEFAULT 'pending', created REAL, UNIQUE(user_id,course_id));
CREATE TABLE IF NOT EXISTS progress(id INTEGER PRIMARY KEY, user_id INTEGER, lesson_id INTEGER, done INTEGER DEFAULT 1, UNIQUE(user_id,lesson_id));
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, name TEXT, email TEXT, subject TEXT, body TEXT, created REAL);
CREATE TABLE IF NOT EXISTS newsletter(id INTEGER PRIMARY KEY, email TEXT UNIQUE, created REAL);
CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT, rating INTEGER, body TEXT, status TEXT DEFAULT 'pending', created REAL);
"""
CCNA_LESSONS = [("Week 1","Class 1 — Networking & CEH Introduction"),("Week 1","Class 2 — Network Fundamentals"),
("Week 1","Class 3 — IP Addressing & Subnetting"),("Week 2","Class 4 — Switching Basics"),
("Week 2","Class 5 — VLANs & Trunking"),("Week 2","Class 6 — Routing Fundamentals"),
("Week 3","Class 7 — Static & Dynamic Routing"),("Week 3","Class 8 — OSPF Single Area"),
("Week 3","Class 9 — ACLs & NAT"),("Week 4","Class 10 — OSPF Areas"),
("Week 4","Class 11 — Route Redistribution + VLAN"),("Week 4","Class 12 — Switching Lab + SVI")]

def init_db():
    with db() as con:
        con.executescript(SCHEMA)
        con.execute("INSERT OR IGNORE INTO courses(slug,title,price_usd,weeks,classes,hours,description) VALUES(?,?,?,?,?,?,?)",
            ("ccna-complete","CCNA Complete Course",50,"Week 1-4",12,"22+ Hours",
             "Basic to advance networking with practical labs, explained in Urdu/Hindi."))
        cid = con.execute("SELECT id FROM courses WHERE slug='ccna-complete'").fetchone()[0]
        if not con.execute("SELECT 1 FROM lessons WHERE course_id=?", (cid,)).fetchone():
            con.executemany("INSERT INTO lessons(course_id,week,title) VALUES(?,?,?)",
                            [(cid,w,t) for w,t in CCNA_LESSONS])
        ae, ap = os.getenv("ADMIN_EMAIL"), os.getenv("ADMIN_PASSWORD")
        if ae and ap and not con.execute("SELECT 1 FROM users WHERE email=?", (ae.lower(),)).fetchone():
            con.execute("INSERT INTO users(name,email,pw,role,created) VALUES(?,?,?,?,?)",
                        ("Zohaib Anwar", ae.lower(), hash_pw(ap), "admin", time.time()))
@app.on_event("startup")
def _startup(): init_db()

# --- auth helpers (pbkdf2 + HMAC JWT, no extra deps) ---
def hash_pw(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000)
    return base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()
def check_pw(pw: str, stored: str) -> bool:
    try:
        salt, dk = [base64.b64decode(x) for x in stored.split("$")]
        return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000), dk)
    except Exception: return False
def _b64(b: bytes) -> str: return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def make_token(user) -> str:
    head = _b64(json.dumps({"alg":"HS256","typ":"JWT"}).encode())
    body = _b64(json.dumps({"sub":user["id"],"email":user["email"],"role":user["role"],
                            "exp":int(time.time())+TOKEN_TTL}).encode())
    sig = _b64(hmac.new(SECRET.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"
def current_user(authorization: str | None):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Login required")
    try:
        head, body, sig = authorization[7:].split(".")
        expect = _b64(hmac.new(SECRET.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expect): raise ValueError
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        if payload["exp"] < time.time(): raise ValueError
    except Exception: raise HTTPException(401, "Invalid or expired token")
    with db() as con:
        u = con.execute("SELECT * FROM users WHERE id=?", (payload["sub"],)).fetchone()
    if not u: raise HTTPException(401, "User not found")
    return u
def require_admin(authorization):
    u = current_user(authorization)
    if u["role"] != "admin": raise HTTPException(403, "Admin only")
    return u

# --- rate limit (in-memory, per IP+bucket) ---
_hits: dict = {}
def rate_limit(request: Request, bucket: str, limit: int, window: int = 60):
    ip = request.client.host if request.client else "?"
    key, now = (ip, bucket), time.time()
    _hits[key] = [t for t in _hits.get(key, []) if now - t < window]
    if len(_hits[key]) >= limit: raise HTTPException(429, "Too many requests, try again shortly")
    _hits[key].append(now)

class Signup(BaseModel): name: str = Field(min_length=2); email: EmailStr; password: str = Field(min_length=8)
class Login(BaseModel): email: EmailStr; password: str
class Contact(BaseModel): name: str; email: EmailStr; subject: str = ""; body: str = Field(min_length=5)
class Newsletter(BaseModel): email: EmailStr
class ReviewIn(BaseModel): rating: int = Field(ge=1, le=5); body: str = Field(min_length=3)
class ScanIn(BaseModel): url: str
class Approve(BaseModel): status: str  # approved | rejected

@app.get("/api/health")
def health(): return {"status":"ok","service":"zohaib-portal","version":"1.0.0"}

@app.post("/api/auth/signup")
def signup(data: Signup, request: Request):
    rate_limit(request, "auth", 20)
    with db() as con:
        if con.execute("SELECT 1 FROM users WHERE email=?", (data.email.lower(),)).fetchone():
            raise HTTPException(409, "Email already registered, please login")
        cur = con.execute("INSERT INTO users(name,email,pw,created) VALUES(?,?,?,?)",
                          (data.name, data.email.lower(), hash_pw(data.password), time.time()))
        u = con.execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone()
    return {"token": make_token(u), "user": {"id":u["id"],"name":u["name"],"email":u["email"],"role":u["role"]}}

@app.post("/api/auth/login")
def login(data: Login, request: Request):
    rate_limit(request, "auth", 20)
    with db() as con:
        u = con.execute("SELECT * FROM users WHERE email=?", (data.email.lower(),)).fetchone()
    if not u or not check_pw(data.password, u["pw"]):
        raise HTTPException(401, "Invalid email or password")
    return {"token": make_token(u), "user": {"id":u["id"],"name":u["name"],"email":u["email"],"role":u["role"]}}

@app.get("/api/me")
def me(authorization: str | None = Header(None)):
    u = current_user(authorization)
    return {"id":u["id"],"name":u["name"],"email":u["email"],"role":u["role"]}

@app.get("/api/courses")
def courses():
    with db() as con: rows = con.execute("SELECT * FROM courses").fetchall()
    return [dict(r) for r in rows]

@app.get("/api/courses/{slug}")
def course_detail(slug: str, authorization: str | None = Header(None)):
    with db() as con:
        c = con.execute("SELECT * FROM courses WHERE slug=?", (slug,)).fetchone()
        if not c: raise HTTPException(404, "Course not found")
        lessons = con.execute("SELECT id,week,title,content_url FROM lessons WHERE course_id=? ORDER BY id", (c["id"],)).fetchall()
        enrolled = False
        if authorization:
            try:
                u = current_user(authorization)
                e = con.execute("SELECT status FROM enrollments WHERE user_id=? AND course_id=?", (u["id"], c["id"])).fetchone()
                enrolled = bool(e and e["status"] == "approved") or u["role"] == "admin"
            except HTTPException: pass
    out = dict(c); out["enrolled"] = enrolled
    out["lessons"] = [dict(l) if enrolled else {**dict(l), "content_url": ""} for l in lessons]
    return out

@app.post("/api/courses/{slug}/enroll")
def enroll(slug: str, authorization: str | None = Header(None)):
    u = current_user(authorization)
    with db() as con:
        c = con.execute("SELECT * FROM courses WHERE slug=?", (slug,)).fetchone()
        if not c: raise HTTPException(404, "Course not found")
        con.execute("INSERT OR IGNORE INTO enrollments(user_id,course_id,created) VALUES(?,?,?)",
                    (u["id"], c["id"], time.time()))
        e = con.execute("SELECT status FROM enrollments WHERE user_id=? AND course_id=?", (u["id"], c["id"])).fetchone()
    return {"status": e["status"],
            "message": "Request received. Contact Zohaib on Telegram @luffyempire77 for payment details (shared in DM only). Access unlocks after payment verification."}

@app.get("/api/admin/enrollments")
def admin_enrollments(authorization: str | None = Header(None)):
    require_admin(authorization)
    with db() as con:
        rows = con.execute("""SELECT e.id,e.status,e.created,u.name,u.email,c.title FROM enrollments e
            JOIN users u ON u.id=e.user_id JOIN courses c ON c.id=e.course_id ORDER BY e.id DESC""").fetchall()
    return [dict(r) for r in rows]

@app.post("/api/admin/enrollments/{eid}")
def admin_decide(eid: int, data: Approve, authorization: str | None = Header(None)):
    require_admin(authorization)
    if data.status not in ("approved","rejected"): raise HTTPException(400, "status must be approved or rejected")
    with db() as con:
        cur = con.execute("UPDATE enrollments SET status=? WHERE id=?", (data.status, eid))
        if not cur.rowcount: raise HTTPException(404, "Enrollment not found")
    return {"id": eid, "status": data.status}

@app.post("/api/lessons/{lesson_id}/complete")
def complete_lesson(lesson_id: int, authorization: str | None = Header(None)):
    u = current_user(authorization)
    with db() as con:
        l = con.execute("SELECT * FROM lessons WHERE id=?", (lesson_id,)).fetchone()
        if not l: raise HTTPException(404, "Lesson not found")
        e = con.execute("SELECT status FROM enrollments WHERE user_id=? AND course_id=?", (u["id"], l["course_id"])).fetchone()
        if u["role"] != "admin" and not (e and e["status"] == "approved"):
            raise HTTPException(403, "Course access not approved yet")
        con.execute("INSERT OR REPLACE INTO progress(user_id,lesson_id,done) VALUES(?,?,1)", (u["id"], lesson_id))
    return {"lesson_id": lesson_id, "done": True}

@app.get("/api/me/dashboard")
def dashboard(authorization: str | None = Header(None)):
    u = current_user(authorization)
    with db() as con:
        rows = con.execute("""SELECT c.slug,c.title,e.status,
            (SELECT COUNT(*) FROM lessons WHERE course_id=c.id) total,
            (SELECT COUNT(*) FROM progress p JOIN lessons l ON l.id=p.lesson_id
             WHERE p.user_id=? AND l.course_id=c.id AND p.done=1) done
            FROM enrollments e JOIN courses c ON c.id=e.course_id WHERE e.user_id=?""",
            (u["id"], u["id"])).fetchall()
    return {"user": {"name":u["name"],"email":u["email"]},
            "courses": [{**dict(r), "percent": round(100*r["done"]/r["total"]) if r["total"] else 0} for r in rows]}

@app.get("/api/me/certificate/{slug}", response_class=HTMLResponse)
def certificate(slug: str, authorization: str | None = Header(None)):
    u = current_user(authorization)
    with db() as con:
        c = con.execute("SELECT * FROM courses WHERE slug=?", (slug,)).fetchone()
        if not c: raise HTTPException(404, "Course not found")
        total = con.execute("SELECT COUNT(*) n FROM lessons WHERE course_id=?", (c["id"],)).fetchone()["n"]
        done = con.execute("""SELECT COUNT(*) n FROM progress p JOIN lessons l ON l.id=p.lesson_id
            WHERE p.user_id=? AND l.course_id=? AND p.done=1""", (u["id"], c["id"])).fetchone()["n"]
    if done < total: raise HTTPException(403, f"Course not complete yet ({done}/{total} classes)")
    return f"""<html><body style="font-family:Georgia,serif;background:#050814;color:#e8eef8;text-align:center;padding:60px">
    <div style="border:3px solid #38bdf8;border-radius:20px;padding:50px;max-width:760px;margin:auto;background:#0a1024">
    <h1 style="color:#fb2c5d">Certificate of Completion</h1><p>This is to certify that</p>
    <h2 style="font-size:40px">{u['name']}</h2><p>has successfully completed</p>
    <h3 style="color:#38bdf8">{c['title']} ({c['weeks']} · {c['classes']} Classes · {c['hours']})</h3>
    <p>Instructor: <b>Zohaib Anwar</b> — Ethical Hacking &amp; Networking Hub</p></div></body></html>"""

@app.post("/api/contact")
def contact(data: Contact, request: Request):
    rate_limit(request, "contact", 10)
    with db() as con:
        con.execute("INSERT INTO messages(name,email,subject,body,created) VALUES(?,?,?,?,?)",
                    (data.name, data.email.lower(), data.subject, data.body, time.time()))
    return {"ok": True, "message": "Message received. Zohaib will reply soon."}

@app.get("/api/admin/messages")
def admin_messages(authorization: str | None = Header(None)):
    require_admin(authorization)
    with db() as con: rows = con.execute("SELECT * FROM messages ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]

@app.post("/api/newsletter")
def newsletter(data: Newsletter, request: Request):
    rate_limit(request, "newsletter", 10)
    with db() as con:
        con.execute("INSERT OR IGNORE INTO newsletter(email,created) VALUES(?,?)", (data.email.lower(), time.time()))
    return {"ok": True, "message": "Subscribed. New courses and security tips will reach your inbox."}

@app.get("/api/reviews")
def reviews():
    with db() as con:
        rows = con.execute("SELECT name,rating,body,created FROM reviews WHERE status='approved' ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]

@app.post("/api/reviews")
def add_review(data: ReviewIn, request: Request, authorization: str | None = Header(None)):
    rate_limit(request, "reviews", 10)
    u = current_user(authorization)
    with db() as con:
        con.execute("INSERT INTO reviews(user_id,name,rating,body,created) VALUES(?,?,?,?,?)",
                    (u["id"], u["name"], data.rating, data.body, time.time()))
    return {"ok": True, "message": "Thanks! Your review will appear after approval."}

@app.post("/api/admin/reviews/{rid}")
def admin_review(rid: int, data: Approve, authorization: str | None = Header(None)):
    require_admin(authorization)
    if data.status not in ("approved","rejected"): raise HTTPException(400, "status must be approved or rejected")
    with db() as con:
        cur = con.execute("UPDATE reviews SET status=? WHERE id=?", (data.status, rid))
        if not cur.rowcount: raise HTTPException(404, "Review not found")
    return {"id": rid, "status": data.status}

# --- online scan demo with SSRF protection ---
def validate_public_url(url: str) -> str:
    if not re.match(r"https?://", url, re.I): url = "https://" + url
    p = urlparse(url)
    if p.scheme not in ("http","https") or not p.hostname:
        raise HTTPException(400, "Only http/https URLs are allowed")
    host = p.hostname.lower()
    if host in ("localhost",) or host.endswith((".local",".internal",".lan")):
        raise HTTPException(400, "Local/private addresses are not allowed")
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        raise HTTPException(400, "Could not resolve that host")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise HTTPException(400, "Local/private addresses are not allowed")
    return url

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None

def safe_fetch(url: str):
    """Fetch with per-hop SSRF validation; returns frontend.FetchResult-compatible object."""
    from shellhunt.frontend import FetchResult
    chain, current = [], url
    opener = urllib.request.build_opener(_NoRedirect)
    for _ in range(6):
        validate_public_url(current)
        req = urllib.request.Request(current, headers={"User-Agent":"ShellHunt-Pro/5.7.0 (+https://zohaibanwar77.github.io/ShellHunt-Pro/)"})
        try:
            resp = opener.open(req, timeout=10)
            status, headers, body = resp.status, dict(resp.headers), resp.read(2_000_000).decode("utf-8","ignore")
        except urllib.error.HTTPError as e:
            status, headers, body = e.code, dict(e.headers or {}), (e.read(2_000_000) or b"").decode("utf-8","ignore")
        chain.append({"url": current, "status": status})
        loc = headers.get("Location") or headers.get("location")
        if status in (301,302,303,307,308) and loc:
            current = urljoin(current, loc); continue
        return FetchResult(url=url, status=status, final_url=current, headers=headers, body=body, redirect_chain=chain)
    raise HTTPException(400, "Too many redirects")

@app.post("/api/scan")
def scan(data: ScanIn, request: Request):
    rate_limit(request, "scan", 5)
    url = validate_public_url(data.url.strip())
    try:
        from shellhunt.frontend import scan_url
        return scan_url(url, fetcher=safe_fetch, fetch_external_scripts=False)
    except HTTPException: raise
    except Exception as e:
        raise HTTPException(502, f"Scan failed: {e}")
