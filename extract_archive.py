#!/usr/bin/env python3
"""Extract Archive.zip (already in this repo) into the working tree.
Run: python3 extract_archive.py
Safe: only writes files from the zip; never deletes anything."""
import io, subprocess, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ZIP_PATH = ROOT / "Archive.zip"

def sh(*a):
    return subprocess.run(a, capture_output=True, text=True)

# 1) Ensure Archive.zip exists locally
if not ZIP_PATH.exists():
    r = sh("git", "show", "HEAD:Archive.zip")
    if r.returncode != 0:
        r2 = sh("gh", "api", "repos/AppelJr/gateone/contents/Archive.zip",
               "-H", "Accept: application/vnd.github.raw")
        if r2.returncode == 0 and r2.stdout:
            ZIP_PATH.write_bytes(r2.stdout.encode("latin1") if isinstance(r2.stdout, str) else r2.stdout)
        else:
            raise SystemExit("Archive.zip not found in repo or working tree")
    else:
        ZIP_PATH.write_bytes(r.stdout.encode("latin1"))

data = ZIP_PATH.read_bytes()
print(f"zip: {len(data)} bytes")

with zipfile.ZipFile(io.BytesIO(data)) as z:
    names = z.namelist()
    print(f"entries: {len(names)}")
    # strip a single top-level 'Archive/' prefix if present
    prefix = ""
    tops = {n.split("/", 1)[0] + "/" for n in names if "/" in n}
    if len(tops) == 1:
        prefix = next(iter(tops))
    written = 0
    for n in names:
        if n.endswith("/"):
            continue
        rel = n[len(prefix):] if prefix and n.startswith(prefix) else n
        if not rel:
            continue
        target = ROOT / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(z.read(n))
        written += 1
        if written <= 40 or written % 50 == 0:
            print(f"  wrote {rel} ({target.stat().st_size} bytes)")
print(f"DONE: wrote {written} files under {ROOT}")
print("top-level:")
for p in sorted(ROOT.iterdir()):
    print(" ", p.name, ("/" if p.is_dir() else ""))
