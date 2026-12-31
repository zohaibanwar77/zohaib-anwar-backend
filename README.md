# Zohaib Anwar — Student Portal Backend (VIP)

FastAPI + SQLite backend for https://zohaibanwar77.github.io/ — student login,
course enrollment with admin approval after payment verification, progress +
certificate, contact form, newsletter, moderated reviews, and a live
ShellHunt-Pro frontend scan demo. Payment details stay DM-only (Telegram
@luffyempire77); this API never handles cards or payment credentials.

## Run locally
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
ADMIN_EMAIL=you@example.com ADMIN_PASSWORD=strong-password \
  .venv/bin/uvicorn app.main:app --reload --port 8000
# API docs: http://localhost:8000/docs
```

## Tests
```bash
.venv/bin/pip install pytest httpx
.venv/bin/python -m pytest tests -q   # 10 tests
```

## Deploy free on Render (one-time, ~5 minutes)
Only Zohaib can do the account signup step; everything else is prepared.
1. Create a free account at https://render.com (sign in with GitHub).
2. Push this `backend/` folder to a GitHub repo, including a copy of the
   ShellHunt-Pro repo as `backend/ShellHunt-Pro/` (the Dockerfile copies it
   in for the scan demo; set `SHELLHUNT_PATH` if you place it elsewhere).
3. In Render: **New → Blueprint**, select the repo — `render.yaml` in this
   folder configures the service automatically. Set `ADMIN_EMAIL` and
   `ADMIN_PASSWORD` when prompted (`JWT_SECRET` is generated for you).
4. Deploy. Render gives a URL like `https://zohaib-portal-api.onrender.com`.
   Check `https://<your-url>/api/health` returns `{"status":"ok"}`.
5. In `portfolio/index.html`, replace the one line
   `const API_BASE = "https://api.zohaibanwar77.example";`
   with your Render URL, then push the portfolio. The Student Portal, Free
   Scan, Reviews, Contact and Newsletter sections go live instantly; until
   then they show a professional "launching soon" message.

Railway alternative: New Project → Deploy from GitHub repo → it detects the
Dockerfile; add the same env vars from `.env.example`.

## API summary
- `POST /api/auth/signup|login`, `GET /api/me` — JWT auth, pbkdf2 passwords
- `GET /api/courses`, `GET /api/courses/{slug}` — CCNA Complete Course seeded
- `POST /api/courses/{slug}/enroll` — pending until admin approves
- `GET/POST /api/admin/enrollments[/{id}]` — approve after payment verified
- `POST /api/lessons/{id}/complete`, `GET /api/me/dashboard`
- `GET /api/me/certificate/{slug}` — HTML certificate at 100% progress
- `POST /api/contact`, `POST /api/newsletter`
- `GET/POST /api/reviews`, `POST /api/admin/reviews/{id}` — moderated
- `POST /api/scan` — ShellHunt-Pro frontend scan; SSRF-protected (private/
  local IPs blocked on every redirect hop), rate-limited 5/min per IP

## Notes
- SQLite file at `DATABASE_PATH` (default `./portal.db`); on Render free tier
  the disk is ephemeral — for permanent data attach a persistent disk or
  move to Postgres later. Back up `portal.db` regularly.
- Lesson `content_url` values are empty until Zohaib adds Drive links per
  class; they are only exposed to approved students.

## Database (permanent) + backups
Set `DATABASE_URL` to the Neon Postgres connection string on Render; student
data then survives redeploys. Without it the app falls back to local SQLite
(tests/dev only). Neon free: 1 GB storage, 100 CU-hours/month, compute sleeps
after 5 idle minutes and wakes automatically, 6-hour restore window.
Weekly backup: `DATABASE_URL=... python scripts/backup_db.py` (needs pg_dump),
store the file outside the repo.
