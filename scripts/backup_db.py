"""Database backup: Neon Postgres via pg_dump, or SQLite file copy.
Usage: DATABASE_URL=postgres://... python scripts/backup_db.py [out_dir]
Keep backups outside the repo (they contain student data). Neon free also
keeps a 6-hour point-in-time restore window; run this weekly for a longer copy."""
import os, shutil, subprocess, sys, time
from pathlib import Path
out = Path(sys.argv[1] if len(sys.argv) > 1 else "backups"); out.mkdir(parents=True, exist_ok=True)
stamp = time.strftime("%Y%m%d-%H%M%S")
url = os.getenv("DATABASE_URL", "").strip()
if url.startswith(("postgres://", "postgresql://")):
    dest = out / f"portal-{stamp}.sql"
    subprocess.run(["pg_dump", "--no-owner", "-f", str(dest), url], check=True)
else:
    src = Path(os.getenv("DATABASE_PATH", "portal.db"))
    dest = out / f"portal-{stamp}.db"; shutil.copy2(src, dest)
print("backup saved:", dest)
