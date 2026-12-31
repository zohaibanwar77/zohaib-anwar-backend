# Zohaib Anwar — Student Portal Backend (VIP)

FastAPI + Postgres (Neon; SQLite fallback for tests/dev) backend for
https://zohaibanwar77.github.io/ — live API:
https://zohaib-anwar-backend.onrender.com — student signup with email
verification, login,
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
.venv/bin/python -m pytest tests -q   # 16 tests
```

## Deploy on Render (live)
Live service: https://zohaib-anwar-backend.onrender.com (Render free tier,
`render.yaml` Blueprint; health check: `/api/health` → `{"status":"ok"}`).
Pushing to this repo's `main` branch redeploys automatically. The
Dockerfile copies in the ShellHunt-Pro source under `shellhunt/` for the
scan demo (set `SHELLHUNT_PATH` if you place it elsewhere). Required env
vars are listed in `.env.example` (`ADMIN_EMAIL`, `ADMIN_PASSWORD`,
`JWT_SECRET`, `DATABASE_URL`); secrets live only in Render, never in git.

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
- Production data lives in Neon Postgres via `DATABASE_URL` (see below), so
  it survives Render redeploys. SQLite at `DATABASE_PATH` (default
  `./portal.db`) is only the local tests/dev fallback.
- Lesson `content_url` values are empty until Zohaib adds Drive links per
  class; they are only exposed to approved students.

## Database (permanent) + backups
Set `DATABASE_URL` to the Neon Postgres connection string on Render; student
data then survives redeploys. Without it the app falls back to local SQLite
(tests/dev only). Neon free: 1 GB storage, 100 CU-hours/month, compute sleeps
after 5 idle minutes and wakes automatically, 6-hour restore window.
Weekly backup: `DATABASE_URL=... python scripts/backup_db.py` (needs pg_dump),
store the file outside the repo.
