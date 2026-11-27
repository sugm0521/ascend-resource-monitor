#!/usr/bin/env python3
import hashlib
import json
from pathlib import Path
import sys

root = Path(__file__).resolve().parent
manifest = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
errors = []
for name, expected in manifest["files"].items():
    path = (root / name).resolve()
    if root not in path.parents or not path.is_file():
        errors.append(name)
    elif hashlib.sha256(path.read_bytes()).hexdigest() != expected["sha256"]:
        errors.append(name)
actual = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc" and p.name != "MANIFEST.json"}
errors += sorted(actual - set(manifest["files"]))
print(json.dumps({"status": "ok" if not errors else "failed", "checked_files": len(manifest["files"]), "errors": errors}))
sys.exit(bool(errors))
