"""Zohaib Anwar — VIP backend: student portal, courses, contact, reviews, scan demo.
FastAPI + SQLite (zero setup). Payment details stay DM-only: admin approves
enrollment after verifying payment manually (no card handling here)."""
import base64, hashlib, hmac, ipaddress, json, logging, os, re, secrets, smtplib, socket, sqlite3, sys, time
from email.message import EmailMessage
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlparse, urljoin
import urllib.request, urllib.error, ssl
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, EmailStr, Field

DB_PATH = os.getenv("DATABASE_PATH", str(Path(__file__).resolve().parent.parent / "portal.db"))
DATABASE_URL = (os.getenv("DATABASE_URL") or "").strip()
IS_PG = DATABASE_URL.startswith(("postgres://", "postgresql://"))
SECRET = os.getenv("JWT_SECRET", "dev-only-change-me-in-production")
TOKEN_TTL = 7 * 24 * 3600
SHELLHUNT_PATH = os.getenv("SHELLHUNT_PATH", str(Path(__file__).resolve().parents[2] / "github" / "ShellHunt-Pro-v57"))
if SHELLHUNT_PATH not in sys.path: sys.path.insert(0, SHELLHUNT_PATH)

app = FastAPI(title="Zohaib Anwar Portal API", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=[
    "https://zohaibanwar77.github.io", "http://localhost:8000", "http://127.0.0.1:8000"],
    allow_methods=["*"], allow_headers=["*"])
app.add_middleware(GZipMiddleware, minimum_size=800)  # compression (FAST)

log = logging.getLogger("portal"); logging.basicConfig(level=logging.INFO, format="%(message)s")
@app.middleware("http")
async def _headers_and_log(request: Request, call_next):
    t0 = time.time(); resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    path = request.url.path
    if path in ("/api/courses", "/api/reviews") or path.startswith("/api/courses/"):
        resp.headers["Cache-Control"] = "public, max-age=60"  # caching (FAST)
    elif path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"  # private data never cached
    log.info(json.dumps({"method": request.method, "path": path, "status": resp.status_code,
                         "ms": round((time.time()-t0)*1000)}))  # structured log, no secrets
    return resp

def _page(limit: int, offset: int):
    return max(1, min(limit, 500)), max(0, offset)  # pagination guard

class _Row(dict):
    """dict row that also supports row[0] like sqlite3.Row."""
    def __getitem__(self, k):
        if isinstance(k, int): return list(self.values())[k]
        return super().__getitem__(k)

class _Result:
    def __init__(self, rows, rowcount=0, lastrowid=None):
        self._rows, self.rowcount, self.lastrowid = rows, rowcount, lastrowid
    def fetchone(self): return self._rows[0] if self._rows else None
    def fetchall(self): return self._rows
    def __iter__(self): return iter(self._rows)

class _PG:
    """Thin Postgres wrapper so the existing sqlite-style queries run unchanged
    on Neon/Supabase Postgres when DATABASE_URL is set (permanent student data).
    Local tests keep using SQLite when DATABASE_URL is absent."""
    def __init__(self):
        import psycopg
        from psycopg.rows import dict_row
        url = DATABASE_URL
        if "sslmode=" not in url:
            url += ("&" if "?" in url else "?") + "sslmode=require"
        self.con = psycopg.connect(url, row_factory=dict_row, connect_timeout=15)
    def _translate(self, sql):
        s = sql.strip()
        m = re.match(r"PRAGMA table_info\((\w+)\)", s, re.I)
        if m:
            return ("SELECT ordinal_position, column_name FROM information_schema.columns "
                    f"WHERE table_name='{m.group(1)}' ORDER BY ordinal_position"), False
        returning = False
        if re.match(r"INSERT OR IGNORE INTO", s, re.I):
            s = re.sub(r"INSERT OR IGNORE INTO", "INSERT INTO", s, flags=re.I) + " ON CONFLICT DO NOTHING"
        elif re.match(r"INSERT OR REPLACE INTO progress", s, re.I):
            s = re.sub(r"INSERT OR REPLACE INTO", "INSERT INTO", s, flags=re.I) + \
                " ON CONFLICT(user_id,lesson_id) DO UPDATE SET done=EXCLUDED.done, updated=EXCLUDED.updated"
        elif re.match(r"INSERT INTO", s, re.I):
            s += " RETURNING id"; returning = True
        s = re.sub(r"ADD COLUMN (?!IF NOT EXISTS)", "ADD COLUMN IF NOT EXISTS ", s, flags=re.I)
        return s.replace("?", "%s"), returning
    def execute(self, sql, params=()):
        s, returning = self._translate(sql)
        cur = self.con.execute(s, params)
        rows = []
        if cur.description:
            rows = [_Row(r) for r in cur.fetchall()]
        lastrowid = rows[0]["id"] if returning and rows else None
        return _Result(rows, cur.rowcount, lastrowid)
    def executemany(self, sql, seq):
        s, _ = self._translate(sql)
        with self.con.cursor() as cur: cur.executemany(s, list(seq))
        return _Result([])
    def executescript(self, script):
        s = script.replace("INTEGER PRIMARY KEY", "SERIAL PRIMARY KEY").replace(" REAL", " DOUBLE PRECISION")
        for stmt in s.split(";"):
            if stmt.strip(): self.con.execute(stmt)
    def commit(self): self.con.commit()
    def rollback(self): self.con.rollback()
    def close(self): self.con.close()

@contextmanager
def db():
    if IS_PG:
        con = _PG()
        try: yield con; con.commit()
        except Exception: con.rollback(); raise
        finally: con.close()
    else:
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
CREATE TABLE IF NOT EXISTS auth_codes(id INTEGER PRIMARY KEY, email TEXT, purpose TEXT, code_hash TEXT, expires REAL, attempts INTEGER DEFAULT 0, created REAL);
CREATE TABLE IF NOT EXISTS watch_log(id INTEGER PRIMARY KEY, user_id INTEGER, lesson_id INTEGER, day TEXT, seconds INTEGER DEFAULT 0, completed INTEGER DEFAULT 0, created REAL);
CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT, rating INTEGER, body TEXT, status TEXT DEFAULT 'pending', created REAL);
"""
CCNA_LESSONS = [("Week 1","Class 1 — Introduction"),("Week 1","Class 2 — Course Explanation"),
("Week 2","Class 1 — TCP vs UDP, Protocols and Port Numbers"),("Week 2","Class 2 — MAC and IP Addressing, APIPA and Subnet Mask"),
("Week 2","Class 3 — Binary Conversion, Network ID and Routing Table"),("Week 2","Class 4 — Server Hardware and EVE-NG Lab Setup"),
("Week 3","Class 1 — EVE-NG Cisco IOS Images and Lab Topology Setup"),("Week 3","Class 2 — Routing Protocols, Router Ports and CLI Modes Lab"),
("Week 3","Class 3 — RIP Routing Lab and Route Verification"),("Week 4","Class 1 — OSPF Areas and Routing Algorithms"),
("Week 4","Class 2 — Route Redistribution Lab and VLAN Introduction"),("Week 4","Class 3 — Switching Lab, VLANs and SVI Configuration")]

def init_db():
    with db() as con:
        con.executescript(SCHEMA)
        pcols=[r[1] for r in con.execute("PRAGMA table_info(progress)")]
        if "updated" not in pcols:
            con.execute("ALTER TABLE progress ADD COLUMN updated REAL")
        cols=[r[1] for r in con.execute("PRAGMA table_info(users)")]
        if "verified" not in cols:
            con.execute("ALTER TABLE users ADD COLUMN verified INTEGER DEFAULT 1")
        if "token_version" not in cols:
            con.execute("ALTER TABLE users ADD COLUMN token_version INTEGER DEFAULT 0")
        if "last_login" not in cols:
            con.execute("ALTER TABLE users ADD COLUMN last_login REAL")
        if "avatar" not in cols:
            con.execute("ALTER TABLE users ADD COLUMN avatar TEXT")
        if "avatar_style" not in cols:
            con.execute("ALTER TABLE users ADD COLUMN avatar_style TEXT")
        con.execute("INSERT OR IGNORE INTO courses(slug,title,price_usd,weeks,classes,hours,description) VALUES(?,?,?,?,?,?,?)",
            ("ccna-complete","CCNA Complete Course",50,"Week 1-4",12,"22+ Hours",
             "Basic to advance networking with practical labs, explained in Urdu/Hindi."))
        cid = con.execute("SELECT id FROM courses WHERE slug='ccna-complete'").fetchone()[0]
        existing=con.execute("SELECT id FROM lessons WHERE course_id=? ORDER BY id",(cid,)).fetchall()
        if not existing:
            con.executemany("INSERT INTO lessons(course_id,week,title) VALUES(?,?,?)",
                            [(cid,w,t) for w,t in CCNA_LESSONS])
        else:  # keep dashboard titles in sync with website curriculum
            for row,(w,t) in zip(existing,CCNA_LESSONS):
                con.execute("UPDATE lessons SET week=?,title=? WHERE id=?",(w,t,row[0]))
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
    tv = user["token_version"] if "token_version" in user.keys() and user["token_version"] else 0
    body = _b64(json.dumps({"sub":user["id"],"email":user["email"],"role":user["role"],"tv":tv,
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
    if ("token_version" in u.keys() and (u["token_version"] or 0) != payload.get("tv",0)):
        raise HTTPException(401, "Session expired, please login again")
    return u
def require_admin(authorization):
    u = current_user(authorization)
    if u["role"] != "admin": raise HTTPException(403, "Admin only")
    return u


# --- email (Brevo HTTPS API first — Render free blocks SMTP; Resend/SMTP fallbacks) ---
LAST_MAIL_ERROR = None  # safe diagnostic: provider + HTTP status/body, never any key
def _env(name):
    v = os.getenv(name)
    return v.strip() if v and v.strip() else None
def email_configured():
    return bool(_env("BREVO_API_KEY") or _env("RESEND_API_KEY") or (_env("SMTP_USER") and _env("SMTP_PASS")))
def _html_wrap(title, inner):
    return (f'<div style="font-family:Segoe UI,Arial,sans-serif;background:#070b1a;padding:28px">'
            f'<div style="max-width:520px;margin:auto;background:#0d1430;border:1px solid #23306b;border-radius:16px;padding:28px;color:#e8ecff">'
            f'<div style="font-size:20px;font-weight:800">Zohaib<span style="color:#ff3b6b">.</span>Anwar</div>'
            f'<h2 style="margin:18px 0 10px;font-size:20px">{title}</h2>{inner}'
            f'<p style="color:#93a0c9;font-size:13px;margin-top:22px">— Zohaib Anwar, Networking &amp; Cybersecurity Expert<br>'
            f'<a href="https://zohaibanwar77.github.io/" style="color:#4da3ff">zohaibanwar77.github.io</a></p></div></div>')
def send_email(to, subject, body, html=None):
    """Returns True if sent. Env: BREVO_API_KEY (first), RESEND_API_KEY, or SMTP_*; sender MAIL_FROM."""
    global LAST_MAIL_ERROR
    sender=_env("MAIL_FROM") or _env("SMTP_USER") or "khattaksadam77@gmail.com"
    brevo=_env("BREVO_API_KEY")
    if brevo:
        try:
            payload={"sender":{"name":"Zohaib Anwar","email":sender},"to":[{"email":to}],
                     "subject":subject,"textContent":body}
            if html: payload["htmlContent"]=html
            req=urllib.request.Request("https://api.brevo.com/v3/smtp/email",
                data=json.dumps(payload).encode(),
                headers={"api-key":brevo,"accept":"application/json","Content-Type":"application/json"})
            with urllib.request.urlopen(req,timeout=15) as r:
                if 200 <= r.status < 300:
                    LAST_MAIL_ERROR=None; return True
                LAST_MAIL_ERROR=f"brevo HTTP {r.status}"
        except urllib.error.HTTPError as e:
            detail=e.read(1000).decode("utf-8","ignore")
            LAST_MAIL_ERROR=f"brevo HTTP {e.code}: {detail}"
            print("brevo email failed:", LAST_MAIL_ERROR, flush=True)
        except Exception as e:
            LAST_MAIL_ERROR=f"brevo {type(e).__name__}: {e}"
            print("brevo email failed:", LAST_MAIL_ERROR, flush=True)
    key=_env("RESEND_API_KEY")
    if key:
        try:
            payload={"from":f"Zohaib Anwar <{sender}>","to":[to],"subject":subject,"text":body}
            if html: payload["html"]=html
            req=urllib.request.Request("https://api.resend.com/emails",
                data=json.dumps(payload).encode(),
                headers={"Authorization":"Bearer "+key,"Content-Type":"application/json"})
            urllib.request.urlopen(req,timeout=15); return True
        except Exception as e:
            print("resend email failed:", e)
    if os.getenv("SMTP_USER") and os.getenv("SMTP_PASS"):
        try:
            msg=EmailMessage(); msg["From"]=f"Zohaib Anwar <{sender}>"; msg["To"]=to; msg["Subject"]=subject
            msg.set_content(body)
            if html: msg.add_alternative(html, subtype="html")
            with smtplib.SMTP(os.getenv("SMTP_HOST","smtp.gmail.com"), int(os.getenv("SMTP_PORT","587")), timeout=15) as srv:
                srv.starttls(); srv.login(os.getenv("SMTP_USER"), os.getenv("SMTP_PASS")); srv.send_message(msg)
            return True
        except Exception as e:
            print("smtp email failed:", e)
    return False
def issue_code(con, email, purpose):
    code=f"{secrets.randbelow(1000000):06d}"
    con.execute("DELETE FROM auth_codes WHERE email=? AND purpose=?", (email,purpose))
    con.execute("INSERT INTO auth_codes(email,purpose,code_hash,expires,created) VALUES(?,?,?,?,?)",
        (email,purpose,hmac.new(SECRET.encode(),code.encode(),hashlib.sha256).hexdigest(),time.time()+900,time.time()))
    return code
def check_code(con, email, purpose, code):
    row=con.execute("SELECT * FROM auth_codes WHERE email=? AND purpose=?", (email,purpose)).fetchone()
    if not row or row["expires"]<time.time(): raise HTTPException(400,"Code expired, request a new one")
    if row["attempts"]>=5: raise HTTPException(429,"Too many attempts, request a new code")
    con.execute("UPDATE auth_codes SET attempts=attempts+1 WHERE id=?", (row["id"],))
    con.commit()  # attempts must survive the error below (brute-force lockout)
    if not hmac.compare_digest(hmac.new(SECRET.encode(),code.strip().encode(),hashlib.sha256).hexdigest(), row["code_hash"]):
        left=max(0,5-(row["attempts"]+1))
        raise HTTPException(400,f"Incorrect code, check your email and try again. {left} attempt(s) left.")
    con.execute("DELETE FROM auth_codes WHERE id=?", (row["id"],))
def mail_code(email, name, code, purpose):
    if purpose=="verify":
        subj="Verify your Zohaib Anwar student account"
        body=(f"Assalam o Alaikum {name},\n\nWelcome to Zohaib Anwar's learning portal. "
              f"Your verification code is: {code}\n\nEnter it on the website within 15 minutes to activate your account. "
              f"If you did not create this account, ignore this email.\n\n— Zohaib Anwar\nhttps://zohaibanwar77.github.io/")
    else:
        subj="Reset your Zohaib Anwar portal password"
        body=(f"Assalam o Alaikum {name},\n\nYour password reset code is: {code}\n\n"
              f"Enter it on the website within 15 minutes. If you did not request this, ignore this email.\n\n— Zohaib Anwar")
    action="activate your account" if purpose=="verify" else "reset your password"
    html=_html_wrap(subj,
        f'<p>Assalam o Alaikum {name},</p><p>Use this code to {action}. It expires in 15 minutes.</p>'
        f'<div style="font-size:34px;font-weight:800;letter-spacing:8px;text-align:center;background:#070b1a;'
        f'border:1px solid #2b3a7d;border-radius:12px;padding:16px;margin:18px 0;color:#4da3ff">{code}</div>'
        f'<p style="color:#93a0c9">If you did not request this, ignore this email — your account stays safe.</p>')
    return send_email(email, subj, body, html)
def welcome_email(email, name):
    html=_html_wrap("Welcome to the Student Portal 🎓",
        f'<p>Assalam o Alaikum {name},</p><p>Your student account is now <b>verified and active</b>.</p>'
        f'<p>Login anytime to see your profile, enrolled courses and progress. Free courses are coming soon.</p>'
        f'<p><a href="https://zohaibanwar77.github.io/#portal" style="display:inline-block;background:linear-gradient(90deg,#2563eb,#ff3b6b);'
        f'color:#fff;text-decoration:none;font-weight:700;padding:12px 22px;border-radius:10px">Open My Dashboard</a></p>'
        f'<p style="color:#93a0c9">Join the community: <a href="https://t.me/ethicalhackingnetworkinghub" style="color:#4da3ff">Ethical Hacking &amp; Networking Hub</a></p>')
    return send_email(email, "Welcome to Zohaib Anwar's Student Portal 🎓",
        f"Assalam o Alaikum {name},\n\nYour student account on zohaibanwar77.github.io is now verified and active.\n"
        f"You can login anytime to see your profile, enrolled courses and progress. Free courses are coming soon.\n\n"
        f"Join the community: https://t.me/ethicalhackingnetworkinghub\n\n— Zohaib Anwar, Networking & Cybersecurity Expert", html)

# --- rate limit (in-memory, per IP+bucket) ---
_hits: dict = {}
def rate_limit(request: Request, bucket: str, limit: int, window: int = 60):
    fwd = request.headers.get("x-forwarded-for","").split(",")[0].strip()
    ip = fwd or (request.client.host if request.client else "?")
    key, now = (ip, bucket), time.time()
    _hits[key] = [t for t in _hits.get(key, []) if now - t < window]
    if len(_hits[key]) >= limit: raise HTTPException(429, "Too many requests, try again shortly")
    _hits[key].append(now)

def password_error(pw: str):
    """Strong password policy (Zohaib, 2026-12-31): 8-16 chars, upper, lower, number, special."""
    missing = []
    if not 8 <= len(pw) <= 16: missing.append("8–16 characters")
    if not re.search(r"[A-Z]", pw): missing.append("one uppercase letter (A–Z)")
    if not re.search(r"[a-z]", pw): missing.append("one lowercase letter (a–z)")
    if not re.search(r"[0-9]", pw): missing.append("one number (0–9)")
    if not re.search(r"[^A-Za-z0-9]", pw): missing.append("one special character (e.g. @ # $ !)")
    return ("Password is too weak — it must have: " + ", ".join(missing) + ".") if missing else None
def require_strong_password(pw: str):
    err = password_error(pw)
    if err: raise HTTPException(400, err)
class Signup(BaseModel): name: str = Field(min_length=2, max_length=80); email: EmailStr; password: str = Field(min_length=1, max_length=64)
class Login(BaseModel): email: EmailStr; password: str
class Contact(BaseModel): name: str = Field(min_length=1, max_length=80); email: EmailStr; subject: str = Field(default="", max_length=150); body: str = Field(min_length=5, max_length=3000)
class Newsletter(BaseModel): email: EmailStr
class ReviewIn(BaseModel): rating: int = Field(ge=1, le=5); body: str = Field(min_length=3, max_length=1000)
class ScanIn(BaseModel): url: str = Field(min_length=3, max_length=500)
class Approve(BaseModel): status: str  # approved | rejected
class VerifyIn(BaseModel): email: EmailStr; code: str = Field(min_length=6, max_length=6)
class EmailIn(BaseModel): email: EmailStr
class ResetIn(BaseModel): email: EmailStr; code: str = Field(min_length=6, max_length=6); password: str = Field(min_length=1)
class WatchIn(BaseModel): seconds: int = Field(default=0, ge=0, le=86400); completed: bool = False
class ProfileIn(BaseModel): name: str = Field(min_length=2, max_length=80)
class ChangePwIn(BaseModel): current_password: str; new_password: str = Field(min_length=1, max_length=64)
class AvatarIn(BaseModel):
    image: str | None = Field(default=None, max_length=400_000)  # data URL, client-side 256x256 compressed
    style: str | None = Field(default=None, max_length=40)      # ready-made preset id
AVATAR_STYLES = {"neon-blue","neon-red","purple","teal","gold","green",
                 "icon-shield","icon-terminal","icon-network","icon-rocket","icon-star","icon-book"}
AVATAR_MAX_BYTES = 180_000

@app.get("/api/health")
def health():
    return {"status":"ok","service":"zohaib-portal","version":"1.0.0",
            "database": "postgres" if IS_PG else "sqlite",
            "mail":{"configured": email_configured(), "last_error": LAST_MAIL_ERROR}}

@app.post("/api/auth/signup")
def signup(data: Signup, request: Request):
    rate_limit(request, "signup", 20); require_strong_password(data.password)
    email=data.email.lower(); name=data.name.strip()
    if len(name)<2: raise HTTPException(400, "Please enter your full name")
    with db() as con:
        existing=con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if existing and existing["verified"]:
            raise HTTPException(409, "Email already registered, please login")
        if existing:
            # Never overwrite an unverified account: only the email owner (code) can activate it.
            code=issue_code(con, email, "verify"); name=existing["name"]
            sent=mail_code(email, name, code, "verify")
            return {"needs_verification": True, "email": email, "email_sent": sent,
                    "message": "This email already has an account waiting for verification. A new code was sent to "+email+" — enter it below. If you forgot the password, use Forgot password after verifying."}
        else:
            cur=con.execute("INSERT INTO users(name,email,pw,created,verified) VALUES(?,?,?,?,0)",
                              (name, email, hash_pw(data.password), time.time()))
            u=con.execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone()
        code=issue_code(con, email, "verify")
    sent=mail_code(email, name, code, "verify")
    return {"needs_verification": True, "email": email, "email_sent": sent,
            "message": ("Verification code sent to "+email+". Enter it below to activate your account." if sent
                        else "Account created. Email service is being set up — contact Zohaib on Telegram @luffyempire77 to activate.")}

@app.post("/api/auth/verify")
def verify(data: VerifyIn, request: Request):
    rate_limit(request, "auth", 20); email=data.email.lower()
    with db() as con:
        u=con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if not u: raise HTTPException(404, "Account not found, please sign up first")
        if u["verified"]: return {"verified": True, "requires_login": True, "message":"Email already verified. Please login to open your dashboard."}
        check_code(con, email, "verify", data.code)
        con.execute("UPDATE users SET verified=1 WHERE id=?", (u["id"],))
        u=con.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
    welcome_email(email, u["name"])
    return {"verified": True, "requires_login": True,
            "message": "Email verified, "+u["name"]+"! Now login with your email and password to open your student dashboard."}

@app.post("/api/auth/resend")
def resend(data: EmailIn, request: Request):
    rate_limit(request, "resend", 5); email=data.email.lower()
    with db() as con:
        u=con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if not u: raise HTTPException(404, "Account not found, please sign up first")
        if u["verified"]: return {"message":"This email is already verified, please login."}
        code=issue_code(con, email, "verify")
    sent=mail_code(email, u["name"], code, "verify")
    return {"email_sent": sent, "message": "New verification code sent to "+email if sent else "Email service is being set up — contact Zohaib on Telegram @luffyempire77."}

@app.post("/api/auth/forgot")
def forgot(data: EmailIn, request: Request):
    rate_limit(request, "resend", 5); email=data.email.lower()
    with db() as con:
        u=con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if not u:
            raise HTTPException(404, "No account found with this email. Please sign up first, or check the email spelling.")
        code=issue_code(con, email, "reset"); uname=u["name"]
    sent=mail_code(email, uname, code, "reset")
    if not sent:
        raise HTTPException(502, "Reset code could not be emailed right now. Please try again in a minute, or contact Zohaib on Telegram @luffyempire77.")
    return {"email_sent": True, "message":"Password reset code sent to "+email+". Check inbox and spam folder — it expires in 15 minutes."}

@app.post("/api/auth/reset")
def reset_pw(data: ResetIn, request: Request):
    rate_limit(request, "auth", 20); require_strong_password(data.password); email=data.email.lower()
    with db() as con:
        u=con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if not u: raise HTTPException(404, "Account not found")
        check_code(con, email, "reset", data.code)
        con.execute("UPDATE users SET pw=?, verified=1, token_version=COALESCE(token_version,0)+1 WHERE id=?", (hash_pw(data.password), u["id"]))
        u=con.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
    return {"requires_login": True, "message":"Password updated, "+u["name"]+". Please login with your new password."}

def user_json(u):
    return {"id":u["id"],"name":u["name"],"email":u["email"],"role":u["role"],
            "verified": bool(u["verified"]) if "verified" in u.keys() else True,
            "avatar": u["avatar"] if "avatar" in u.keys() else None,
            "avatar_style": u["avatar_style"] if "avatar_style" in u.keys() else None,
            "member_since": u["created"]}

@app.post("/api/auth/login")
def login(data: Login, request: Request):
    rate_limit(request, "login", 30)
    with db() as con:
        u=con.execute("SELECT * FROM users WHERE email=?", (data.email.lower(),)).fetchone()
    if not u:
        check_pw(data.password, hash_pw("dummy-password-for-timing"))
        raise HTTPException(401, "Invalid email or password")
    if not check_pw(data.password, u["pw"]):
        raise HTTPException(401, "Invalid email or password")
    if "verified" in u.keys() and not u["verified"]:
        raise HTTPException(403, "Please verify your email first — enter the code sent to "+u["email"])
    with db() as con:
        con.execute("UPDATE users SET last_login=? WHERE id=?", (time.time(), u["id"]))
    return {"token": make_token(u), "user": user_json(u)}

@app.get("/api/me")
def me(authorization: str | None = Header(None)):
    u = current_user(authorization)
    return user_json(u)

@app.patch("/api/me")
def update_profile(data: ProfileIn, authorization: str | None = Header(None)):
    u=current_user(authorization); name=data.name.strip()
    if len(name)<2: raise HTTPException(400, "Please enter your full name")
    with db() as con:
        con.execute("UPDATE users SET name=? WHERE id=?", (name, u["id"]))
        u=con.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
    return {"user": user_json(u), "message": "Profile saved."}

@app.put("/api/me/avatar")
def set_avatar(data: AvatarIn, authorization: str | None = Header(None)):
    u=current_user(authorization)
    if data.style is not None:
        if data.style not in AVATAR_STYLES:
            raise HTTPException(400, "Unknown avatar style")
        with db() as con:
            con.execute("UPDATE users SET avatar=NULL, avatar_style=? WHERE id=?", (data.style, u["id"]))
            u=con.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
        return {"user": user_json(u), "message": "Avatar updated."}
    img=(data.image or "").strip()
    m=re.match(r"^data:image/(jpeg|png|webp);base64,([A-Za-z0-9+/=\s]+)$", img)
    if not m:
        raise HTTPException(400, "Please upload a JPG, PNG or WebP picture")
    try: raw=base64.b64decode(m.group(2), validate=True)
    except Exception: raise HTTPException(400, "Picture data is not valid")
    if len(raw)>AVATAR_MAX_BYTES:
        raise HTTPException(413, "Picture is too large — please choose a smaller picture")
    kind=m.group(1)
    magic_ok = (kind=="jpeg" and raw[:3]==b"\xff\xd8\xff") or \
               (kind=="png" and raw[:8]==b"\x89PNG\r\n\x1a\n") or \
               (kind=="webp" and raw[:4]==b"RIFF" and raw[8:12]==b"WEBP")
    if not magic_ok:
        raise HTTPException(400, "File is not a real "+kind.upper()+" picture")
    with db() as con:
        con.execute("UPDATE users SET avatar=?, avatar_style=NULL WHERE id=?", (img, u["id"]))
        u=con.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
    return {"user": user_json(u), "message": "Profile picture updated."}

@app.delete("/api/me/avatar")
def remove_avatar(authorization: str | None = Header(None)):
    u=current_user(authorization)
    with db() as con:
        con.execute("UPDATE users SET avatar=NULL, avatar_style=NULL WHERE id=?", (u["id"],))
        u=con.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
    return {"user": user_json(u), "message": "Profile picture removed."}

@app.post("/api/me/change-password")
def change_password(data: ChangePwIn, authorization: str | None = Header(None)):
    u=current_user(authorization)
    if not check_pw(data.current_password, u["pw"]):
        raise HTTPException(401, "Current password is incorrect")
    require_strong_password(data.new_password)
    if data.new_password==data.current_password:
        raise HTTPException(400, "New password must be different from current password")
    with db() as con:
        con.execute("UPDATE users SET pw=?, token_version=COALESCE(token_version,0)+1 WHERE id=?",
                    (hash_pw(data.new_password), u["id"]))
        u=con.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
    return {"token": make_token(u), "message": "Password changed. Other devices have been logged out."}

@app.post("/api/me/logout-all")
def logout_all(authorization: str | None = Header(None)):
    u=current_user(authorization)
    with db() as con:
        con.execute("UPDATE users SET token_version=COALESCE(token_version,0)+1 WHERE id=?", (u["id"],))
    return {"message": "Logged out from all devices."}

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
        e = con.execute("SELECT * FROM enrollments WHERE user_id=? AND course_id=?", (u["id"], c["id"])).fetchone()
        if e and e["status"]=="rejected":
            con.execute("UPDATE enrollments SET status='pending', created=? WHERE id=?", (time.time(), e["id"]))
        elif not e:
            con.execute("INSERT INTO enrollments(user_id,course_id,created) VALUES(?,?,?)", (u["id"], c["id"], time.time()))
        e = con.execute("SELECT status FROM enrollments WHERE user_id=? AND course_id=?", (u["id"], c["id"])).fetchone()
    msgs={"approved":"You already have access to this course — open My Courses in your dashboard.",
          "pending":"Request received — payment verification pending. Contact Zohaib on Telegram @luffyempire77 for payment details (shared in DM only) and send the payment screenshot with your email. Access unlocks after verification."}
    return {"status": e["status"], "message": msgs.get(e["status"], msgs["pending"])}

@app.get("/api/admin/enrollments")
def admin_enrollments(limit: int = 100, offset: int = 0, authorization: str | None = Header(None)):
    require_admin(authorization); limit, offset = _page(limit, offset)
    with db() as con:
        rows = con.execute("""SELECT e.id,e.status,e.created,u.name,u.email,c.title FROM enrollments e
            JOIN users u ON u.id=e.user_id JOIN courses c ON c.id=e.course_id ORDER BY e.id DESC LIMIT ? OFFSET ?""",
            (limit, offset)).fetchall()
    return [dict(r) for r in rows]

@app.post("/api/admin/enrollments/{eid}")
def admin_decide(eid: int, data: Approve, authorization: str | None = Header(None)):
    require_admin(authorization)
    if data.status not in ("approved","rejected"): raise HTTPException(400, "status must be approved or rejected")
    with db() as con:
        cur = con.execute("UPDATE enrollments SET status=? WHERE id=?", (data.status, eid))
        if not cur.rowcount: raise HTTPException(404, "Enrollment not found")
        row = con.execute("""SELECT u.name,u.email,c.title FROM enrollments e JOIN users u ON u.id=e.user_id
            JOIN courses c ON c.id=e.course_id WHERE e.id=?""",(eid,)).fetchone()
    if row and data.status=="approved":
        html=_html_wrap("Course access activated 🎉",
            f"<p>Assalam o Alaikum {row['name']},</p><p>Your payment is verified and <b>{row['title']}</b> is now unlocked in your student dashboard.</p>"
            '<p><a href="https://zohaibanwar77.github.io/#portal" style="display:inline-block;background:linear-gradient(90deg,#2563eb,#ff3b6b);color:#fff;text-decoration:none;font-weight:700;padding:12px 22px;border-radius:10px">Open My Courses</a></p>')
        send_email(row["email"], "Your course access is activated — "+row["title"],
                   f"Assalam o Alaikum {row['name']},\n\nYour payment is verified and {row['title']} is now unlocked.\nLogin: https://zohaibanwar77.github.io/#portal\n\n— Zohaib Anwar", html)
    return {"id": eid, "status": data.status}

def _lesson_access(con, u, lesson_id):
    l = con.execute("SELECT * FROM lessons WHERE id=?", (lesson_id,)).fetchone()
    if not l: raise HTTPException(404, "Lesson not found")
    c = con.execute("SELECT * FROM courses WHERE id=?", (l["course_id"],)).fetchone()
    e = con.execute("SELECT status FROM enrollments WHERE user_id=? AND course_id=?", (u["id"], l["course_id"])).fetchone()
    approved = u["role"] == "admin" or (e and e["status"] == "approved") or (c and not c["price_usd"])
    if not approved: raise HTTPException(403, "Course access not approved yet")
    return l

def _record_watch(con, u, lesson_id, seconds, completed):
    import datetime
    day = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=5))).strftime("%Y-%m-%d")  # Asia/Karachi
    con.execute("INSERT INTO watch_log(user_id,lesson_id,day,seconds,completed,created) VALUES(?,?,?,?,?,?)",
                (u["id"], lesson_id, day, int(seconds), 1 if completed else 0, time.time()))
    if completed:
        con.execute("INSERT OR REPLACE INTO progress(user_id,lesson_id,done,updated) VALUES(?,?,1,?)",
                    (u["id"], lesson_id, time.time()))

@app.post("/api/lessons/{lesson_id}/complete")
def complete_lesson(lesson_id: int, authorization: str | None = Header(None)):
    u = current_user(authorization)
    with db() as con:
        _lesson_access(con, u, lesson_id)
        already = con.execute("SELECT 1 FROM progress WHERE user_id=? AND lesson_id=? AND done=1", (u["id"], lesson_id)).fetchone()
        _record_watch(con, u, lesson_id, 0, not already)
        if already:  # keep done, just refresh timestamp
            con.execute("UPDATE progress SET updated=? WHERE user_id=? AND lesson_id=?", (time.time(), u["id"], lesson_id))
    return {"lesson_id": lesson_id, "done": True, "saved": True}

@app.post("/api/lessons/{lesson_id}/watch")
def watch_lesson(lesson_id: int, data: WatchIn, authorization: str | None = Header(None)):
    """Save how much of a lesson video the student watched (daily activity)."""
    u = current_user(authorization)
    with db() as con:
        _lesson_access(con, u, lesson_id)
        _record_watch(con, u, lesson_id, data.seconds, data.completed)
    return {"lesson_id": lesson_id, "seconds_saved": data.seconds, "completed": data.completed, "saved": True}

@app.post("/api/lessons/{lesson_id}/uncomplete")
def uncomplete_lesson(lesson_id: int, authorization: str | None = Header(None)):
    u = current_user(authorization)
    with db() as con:
        _lesson_access(con, u, lesson_id)
        con.execute("DELETE FROM progress WHERE user_id=? AND lesson_id=?", (u["id"], lesson_id))
    return {"lesson_id": lesson_id, "done": False, "saved": True}

@app.get("/api/me/dashboard")
def dashboard(authorization: str | None = Header(None)):
    import datetime
    u = current_user(authorization)
    tz = datetime.timezone(datetime.timedelta(hours=5))  # Asia/Karachi
    today = datetime.datetime.now(tz).date()
    with db() as con:
        rows = con.execute("""SELECT c.id cid,c.slug,c.title,c.weeks,c.classes,c.hours,e.status,
            (SELECT COUNT(*) FROM lessons WHERE course_id=c.id) total,
            (SELECT COUNT(*) FROM progress p JOIN lessons l ON l.id=p.lesson_id
             WHERE p.user_id=? AND l.course_id=c.id AND p.done=1) done
            FROM enrollments e JOIN courses c ON c.id=e.course_id WHERE e.user_id=?""",
            (u["id"], u["id"])).fetchall()
        # one lessons query for all courses (no N+1)
        all_lessons = con.execute("""SELECT l.id,l.course_id,l.week,l.title,l.content_url,
            COALESCE(p.done,0) done, p.updated
            FROM lessons l LEFT JOIN progress p ON p.lesson_id=l.id AND p.user_id=?
            WHERE l.course_id IN (SELECT course_id FROM enrollments WHERE user_id=?) ORDER BY l.id""",
            (u["id"], u["id"])).fetchall()
        by_course = {}
        for l in all_lessons: by_course.setdefault(l["course_id"], []).append(l)
        courses_out = []
        for r in rows:
            lessons = by_course.get(r["cid"], [])
            approved = r["status"] == "approved" or u["role"] == "admin"
            courses_out.append({
                "slug": r["slug"], "title": r["title"], "weeks": r["weeks"],
                "classes": r["classes"], "hours": r["hours"], "status": r["status"],
                "total": r["total"], "done": r["done"],
                "percent": round(100*r["done"]/r["total"]) if r["total"] else 0,
                "lessons": [{**dict(l), "done": bool(l["done"]),
                             "content_url": l["content_url"] if approved else ""} for l in lessons]})
        daily = []
        for i in range(6, -1, -1):
            day = (today - datetime.timedelta(days=i)).isoformat()
            w = con.execute("""SELECT COALESCE(SUM(seconds),0) secs,
                COALESCE(SUM(completed),0) completed, COUNT(DISTINCT lesson_id) lessons
                FROM watch_log WHERE user_id=? AND day=?""", (u["id"], day)).fetchone()
            daily.append({"day": day, "watch_seconds": w["secs"],
                          "watch_minutes": round(w["secs"]/60, 1),
                          "lessons_completed": w["completed"], "lessons_touched": w["lessons"]})
        totals = con.execute("""SELECT COALESCE(SUM(seconds),0) secs, COALESCE(SUM(completed),0) completed
            FROM watch_log WHERE user_id=?""", (u["id"],)).fetchone()
    cont=None
    for c in courses_out:
        if c["status"]=="approved" and c["percent"]<100:
            nxt=next((l for l in c["lessons"] if not l["done"]), None)
            if nxt: cont={"course_title":c["title"],"slug":c["slug"],"percent":c["percent"],
                          "next_lesson":nxt["title"],"next_week":nxt["week"]}; break
    streak=0
    for r in reversed(daily):
        if r["lessons_completed"] or r["watch_seconds"]: streak+=1
        elif r is daily[-1]: continue
        else: break
    return {"user": user_json(u), "courses": courses_out, "continue_learning": cont,
            "streak_days": streak,
            "announcements": ["Free courses are coming soon — they will appear in My Courses automatically.",
                              "Daily videos on TikTok @hacknet.hub and updates in the Telegram channel Ethical Hacking & Networking Hub."],
            "daily_activity": daily, "today": daily[-1],
            "totals": {"watch_seconds": totals["secs"],
                       "watch_minutes": round(totals["secs"]/60, 1),
                       "lessons_completed": totals["completed"]}}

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
    import html as _h, datetime
    cert_id=hmac.new(SECRET.encode(), f"cert:{u['id']}:{slug}".encode(), hashlib.sha256).hexdigest()[:12].upper()
    issued=datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=5))).strftime("%d %b %Y")
    return f"""<html><head><title>Certificate — {_h.escape(u['name'])}</title></head><body style="font-family:Georgia,serif;background:#050814;color:#e8eef8;text-align:center;padding:60px">
    <div style="border:3px solid #38bdf8;border-radius:20px;padding:50px;max-width:760px;margin:auto;background:#0a1024">
    <h1 style="color:#fb2c5d">Certificate of Completion</h1><p>This is to certify that</p>
    <h2 style="font-size:40px">{_h.escape(u['name'])}</h2><p>has successfully completed</p>
    <h3 style="color:#38bdf8">{_h.escape(c['title'])} ({c['weeks']} · {c['classes']} Classes · {c['hours']})</h3>
    <p>Instructor: <b>Zohaib Anwar</b> — Ethical Hacking &amp; Networking Hub</p>
    <p style="color:#93a0c9">Issued: {issued} · Certificate ID: {cert_id}</p>
    <button onclick="window.print()" style="background:linear-gradient(90deg,#2563eb,#ff3b6b);color:#fff;border:0;padding:12px 24px;border-radius:10px;font-weight:700;cursor:pointer">Print / Save as PDF</button>
    </div></body></html>"""

@app.post("/api/contact")
def contact(data: Contact, request: Request):
    rate_limit(request, "contact", 10)
    with db() as con:
        con.execute("INSERT INTO messages(name,email,subject,body,created) VALUES(?,?,?,?,?)",
                    (data.name, data.email.lower(), data.subject, data.body, time.time()))
    send_email("khattaksadam77@gmail.com", "Website message: "+(data.subject or "Contact form"),
               f"From: {data.name} <{data.email.lower()}>\n\n{data.body}")
    return {"ok": True, "message": "Message received. Zohaib will reply soon."}

@app.get("/api/admin/messages")
def admin_messages(limit: int = 100, offset: int = 0, authorization: str | None = Header(None)):
    require_admin(authorization); limit, offset = _page(limit, offset)
    with db() as con: rows = con.execute("SELECT * FROM messages ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
    return [dict(r) for r in rows]

@app.post("/api/newsletter")
def newsletter(data: Newsletter, request: Request):
    rate_limit(request, "newsletter", 10)
    with db() as con:
        cur=con.execute("INSERT OR IGNORE INTO newsletter(email,created) VALUES(?,?)", (data.email.lower(), time.time()))
    return {"ok": True, "message": "Subscribed. New courses and security tips will reach your inbox." if cur.rowcount
            else "This email is already subscribed."}

@app.get("/api/reviews")
def reviews(limit: int = 50, offset: int = 0):
    limit, offset = _page(limit, offset)
    with db() as con:
        rows = con.execute("SELECT name,rating,body,created FROM reviews WHERE status='approved' ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
    return [dict(r) for r in rows]

@app.post("/api/reviews")
def add_review(data: ReviewIn, request: Request, authorization: str | None = Header(None)):
    rate_limit(request, "reviews", 10)
    u = current_user(authorization)
    with db() as con:
        con.execute("INSERT INTO reviews(user_id,name,rating,body,created) VALUES(?,?,?,?,?)",
                    (u["id"], u["name"], data.rating, data.body, time.time()))
    return {"ok": True, "message": "Thanks! Your review will appear after approval."}

@app.get("/api/admin/reviews")
def admin_reviews(limit: int = 100, offset: int = 0, authorization: str | None = Header(None)):
    require_admin(authorization); limit, offset = _page(limit, offset)
    with db() as con: rows=con.execute("SELECT * FROM reviews ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
    return [dict(r) for r in rows]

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
        req = urllib.request.Request(current, headers={"User-Agent":"ShellHunt-Pro/6.1.0 (+https://zohaibanwar77.github.io/ShellHunt-Pro/)"})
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
        raise HTTPException(502, "Scan failed — the site may be down or blocking scans. Check the URL and try again.")

# --- ShellHunt-Pro v6.0 cloud monitor (free tier) ---
# Periodic backend checks so alerts can arrive while the user's PC is
# off. Free-tier honesty: checks are periodic (not real-time), the
# free server may sleep/wake, alert volume is capped. Registrations
# are kept in-process + hashed baseline of the homepage; no secrets.
_monitor_sites: dict = {}

class MonitorIn(BaseModel):
    site_url: str = Field(min_length=3, max_length=500)
    alert_target: str = Field(default="", max_length=200)

def _monitor_fingerprint(url: str) -> str:
    result = safe_fetch(url)
    body = getattr(result, "body", result)
    return hashlib.sha256(body if isinstance(body, bytes)
                          else str(body).encode()).hexdigest()

@app.post("/api/monitor/register")
def monitor_register(data: MonitorIn, request: Request):
    rate_limit(request, "monitor", 5)
    url = validate_public_url(data.site_url.strip())
    try:
        fingerprint = _monitor_fingerprint(url)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(502, "Could not fetch the site to start monitoring. Check the URL and try again.")
    _monitor_sites[url] = {"fingerprint": fingerprint,
                           "alert_target": data.alert_target,
                           "registered_at": int(time.time()),
                           "checks": 0}
    return {"status": "registered", "site_url": url,
            "free_tier": "Periodic checks on the free backend; server may sleep/wake; alert cap applies. No subscription needed to start."}

@app.post("/api/monitor/check")
def monitor_check(data: MonitorIn, request: Request):
    rate_limit(request, "monitor", 10)
    url = validate_public_url(data.site_url.strip())
    entry = _monitor_sites.get(url)
    if not entry:
        raise HTTPException(404, "Site not registered for cloud monitoring.")
    try:
        current = _monitor_fingerprint(url)
    except Exception:
        return {"status": "unreachable", "site_url": url,
                "alert": "Site did not respond — check hosting."}
    entry["checks"] += 1
    changed = current != entry["fingerprint"]
    if changed:
        entry["fingerprint"] = current
    return {"status": "changed" if changed else "ok", "site_url": url,
            "checks": entry["checks"],
            "alert": ("Homepage changed since last check — run a full "
                      "ShellHunt-Pro scan." if changed else None)}

# --- SiteGuard 24/7 watch (uptime + SSL + domain, scheduled) ---
# Free-tier honesty (also returned by the API): checks are periodic, not
# real-time; the free server may sleep between checks, so a check can run
# late; registry is in-process (a redeploy clears it — re-register);
# caps below keep the free tier free. Alerts are returned as ready-to-send
# text; delivery (Telegram/email) uses the owner's own configured channel.
SITEGUARD_LIMITS = {
    "max_sites": 25,
    "min_interval_minutes": 60,
    "default_interval_minutes": 360,
    "checks_per_run_cap": 25,
    "note": ("Free tier: periodic checks (not real-time), free server may "
             "sleep/wake so checks can run late, registry resets on "
             "redeploy. No subscription needed to start."),
}
_siteguard_sites: dict = {}

class SiteGuardIn(BaseModel):
    site_url: str = Field(min_length=3, max_length=500)
    alert_target: str = Field(default="", max_length=200)
    interval_minutes: int = Field(default=360, ge=60, le=10080)

def _sg_ssl_days(host: str, timeout: float = 8.0):
    import datetime as _dt
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
    expires = _dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
    expires = expires.replace(tzinfo=_dt.timezone.utc)
    return (expires - _dt.datetime.now(_dt.timezone.utc)).days

def _sg_domain_days(host: str, timeout: float = 8.0):
    import datetime as _dt
    parts = host.split(".")
    domain = ".".join(parts[-2:]) if len(parts) >= 2 else host
    req = urllib.request.Request(f"https://rdap.org/domain/{domain}",
                                 headers={"User-Agent": "ShellHunt-Pro SiteGuard"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    for event in data.get("events", []):
        if event.get("eventAction") == "expiration":
            when = _dt.datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
            return (when - _dt.datetime.now(_dt.timezone.utc)).days
    return None

def siteguard_evaluate(url: str, *, fetch=None, ssl_check=None, domain_check=None) -> dict:
    """Uptime + SSL + domain verdict. Injectables keep it unit-testable."""
    host = (urlparse(url).hostname or "").lower()
    result = {"url": url, "host": host, "up": False, "status": None,
              "response_ms": None, "ssl_days_left": None,
              "domain_days_left": None, "alerts": [], "level": "ok",
              "checked_at": int(time.time())}
    started = time.time()
    try:
        status = fetch(url) if fetch else safe_fetch(url).status
        result["status"] = status
        result["up"] = bool(status and status < 500)
        result["response_ms"] = int((time.time() - started) * 1000)
        if not result["up"]:
            result["alerts"].append(f"Site returned HTTP {status} — it may be down. Check hosting now.")
    except Exception as exc:
        result["alerts"].append(f"Site unreachable ({type(exc).__name__}) — check hosting/DNS now.")
    try:
        days = (ssl_check or _sg_ssl_days)(host)
        result["ssl_days_left"] = days
        if days < 0:
            result["alerts"].append("SSL certificate has EXPIRED — visitors see a security warning. Renew today.")
        elif days <= 14:
            result["alerts"].append(f"SSL certificate expires in {days} days — renew now.")
        elif days <= 30:
            result["alerts"].append(f"SSL certificate expires in {days} days — plan renewal.")
    except Exception:
        result["alerts"].append("SSL check failed — certificate may be missing or invalid.")
    try:
        days = (domain_check or _sg_domain_days)(host)
        if days is not None:
            result["domain_days_left"] = days
            if days <= 30:
                result["alerts"].append(f"Domain registration expires in {days} days — renew or anyone can take it.")
    except Exception:
        pass  # RDAP is best-effort
    if not result["up"] or (result["ssl_days_left"] is not None and result["ssl_days_left"] < 0):
        result["level"] = "critical"
    elif result["alerts"]:
        result["level"] = "warning"
    result["alert_text"] = siteguard_alert_text(result)
    return result

def siteguard_alert_text(result: dict) -> str:
    icon = {"critical": "🚨", "warning": "⚠️", "ok": "✅"}[result["level"]]
    lines = [f"{icon} SiteGuard — {result['host']}",
             f"Status: {'UP' if result['up'] else 'DOWN'}"
             + (f" (HTTP {result['status']}, {result['response_ms']} ms)" if result["status"] else "")]
    if result["ssl_days_left"] is not None:
        lines.append(f"SSL: {result['ssl_days_left']} days left")
    if result["domain_days_left"] is not None:
        lines.append(f"Domain: {result['domain_days_left']} days left")
    lines += [f"• {a}" for a in result["alerts"]] or ["• All checks passed."]
    lines.append("— ShellHunt-Pro SiteGuard (free periodic watch)")
    return "\n".join(lines)

def _sg_due(entry: dict, now: float) -> bool:
    return now - entry.get("last_check", 0) >= entry["interval_minutes"] * 60

@app.post("/api/siteguard/check")
def siteguard_check(data: SiteGuardIn, request: Request):
    rate_limit(request, "siteguard", 10)
    url = validate_public_url(data.site_url.strip())
    return {**siteguard_evaluate(url), "free_tier": SITEGUARD_LIMITS}

@app.post("/api/siteguard/register")
def siteguard_register(data: SiteGuardIn, request: Request):
    rate_limit(request, "siteguard", 5)
    url = validate_public_url(data.site_url.strip())
    if url not in _siteguard_sites and len(_siteguard_sites) >= SITEGUARD_LIMITS["max_sites"]:
        raise HTTPException(429, "Free-tier SiteGuard site cap reached.")
    result = siteguard_evaluate(url)
    _siteguard_sites[url] = {
        "alert_target": data.alert_target,
        "interval_minutes": max(data.interval_minutes, SITEGUARD_LIMITS["min_interval_minutes"]),
        "registered_at": int(time.time()), "last_check": time.time(),
        "checks": 1, "last_level": result["level"]}
    return {"status": "registered", "site_url": url, "result": result,
            "free_tier": SITEGUARD_LIMITS}

@app.get("/api/siteguard/sites")
def siteguard_sites():
    return {"sites": [{"site_url": url, "interval_minutes": e["interval_minutes"],
                       "checks": e["checks"], "last_level": e["last_level"],
                       "last_check": int(e["last_check"])}
                      for url, e in _siteguard_sites.items()],
            "free_tier": SITEGUARD_LIMITS}

@app.post("/api/siteguard/run-due")
def siteguard_run_due(request: Request, x_cron_token: str | None = Header(None)):
    """Scheduler entry point (external cron pings this): checks every due
    site and returns alert texts for warning/critical results. If
    SITEGUARD_CRON_TOKEN is set, the matching header is required."""
    expected = os.getenv("SITEGUARD_CRON_TOKEN", "")
    if expected and not hmac.compare_digest(x_cron_token or "", expected):
        raise HTTPException(403, "Bad cron token.")
    rate_limit(request, "siteguard-cron", 30)
    now = time.time()
    checked, alerts = [], []
    for url, entry in list(_siteguard_sites.items()):
        if len(checked) >= SITEGUARD_LIMITS["checks_per_run_cap"]:
            break
        if not _sg_due(entry, now):
            continue
        result = siteguard_evaluate(url)
        entry.update({"last_check": now, "last_level": result["level"]})
        entry["checks"] += 1
        checked.append({"site_url": url, "level": result["level"]})
        if result["level"] != "ok":
            alerts.append({"site_url": url, "alert_target": entry["alert_target"],
                           "alert_text": result["alert_text"]})
    return {"checked": checked, "alerts": alerts, "free_tier": SITEGUARD_LIMITS}
