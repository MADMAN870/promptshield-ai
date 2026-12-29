#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PHASE="${1:-all}"
case "$PHASE" in all|inventory|code|deps|ml|runtime|tests) ;; *) echo "Usage: $0 [all|inventory|code|deps|ml|runtime|tests]" >&2; exit 2;; esac

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p reports
REPORT="reports/audit_${STAMP}_${PHASE}.txt"
exec > >(tee "$REPORT") 2>&1
echo "PromptShield read-only audit | UTC=$STAMP | phase=$PHASE | root=$ROOT"
echo "No tests, training, installs, cleanup, network requests, or source edits are performed."
echo "Secret values and .env contents are never printed."

section() { printf '\n===== %s =====\n' "$1"; }

inventory() {
  section "INVENTORY"
  find . -mindepth 1 -maxdepth 1 ! -name .env -printf '%f\n' | sort
  echo "-- Deployment/config files --"
  find . -maxdepth 4 -type f \( -iname 'Dockerfile*' -o -iname '*compose*.yml' -o -iname '*compose*.yaml' -o -iname '*.service' -o -iname 'nginx.conf' -o -iname 'Caddyfile' -o -iname 'Procfile' -o -iname 'fly.toml' -o -iname 'pyproject.toml' -o -iname '.gitlab-ci.yml' -o -iname 'Makefile' \) ! -path './.venv/*' ! -path './reports/*' -print | sort
  echo "-- Git --"
  if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then git status --short; else echo "No Git repository."; fi
  echo "-- Disk --"
  df -h "$ROOT" || true
}

code_scan() {
  section "STATIC PATTERN LOCATIONS (no source lines or matched values printed)"
  python - <<'PY'
from pathlib import Path
import re
roots = [Path(x) for x in ("app", "scripts", "tests", "frontend")]
patterns = {
 "dynamic_eval_exec": r"\b(eval|exec)\s*\(",
 "shell_execution": r"\b(subprocess\.(run|Popen|call)|os\.system)\s*\(",
 "unsafe_deserialization": r"\b(pickle\.loads?|joblib\.load)\s*\(",
 "weak_hash": r"\b(hashlib\.(md5|sha1)|MD5|SHA1)\b",
 "tls_verification_disabled": r"verify\s*=\s*False",
 "wildcard_cors": r"allow_origins\s*=\s*\[\s*['\"]\*['\"]",
 "debug_or_reload": r"\b(debug|reload)\s*=\s*True",
}
total = 0
for root in roots:
    if not root.exists(): continue
    for p in root.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in {".py",".js",".html",".ts",".sh",".yml",".yaml",".toml"}: continue
        if any(x in {".venv","node_modules","__pycache__","reports"} for x in p.parts): continue
        try: lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError: continue
        for n, line in enumerate(lines, 1):
            for label, pattern in patterns.items():
                if re.search(pattern, line, re.I):
                    print(f"{p}:{n}: {label}")
                    total += 1
print(f"Total pattern locations: {total}")
print("Pattern matches require manual review; no matches do not prove safety.")
PY
}

deps() {
  section "DEPENDENCIES"
  if [[ -f requirements.txt ]]; then
    echo "-- Direct requirements --"
    sed -E 's/[[:space:]]+#.*$//' requirements.txt | grep -E '^[A-Za-z0-9_.-]+([<=>!~].*)?$' || true
  fi
  if [[ -x .venv/bin/python ]]; then
    echo "-- pip check --"
    .venv/bin/python -m pip check 2>&1 || true
    echo "-- Installed versions --"
    .venv/bin/python -m pip list --format=columns 2>&1 || true
  else echo "Project .venv not found; installed dependency check skipped."; fi
}

ml() {
  section "MODEL / DATASET METADATA"
  python - <<'PY'
from pathlib import Path
import json, hashlib
for name in ("models/metadata_v7.json", "models/metadata_v6.json"):
    p=Path(name)
    if not p.is_file(): continue
    print(f"\n{name}:")
    try:
        d=json.loads(p.read_text(encoding="utf-8"))
        for k in ("version","algorithm","total_training_samples","skipped_duplicate_rows","skipped_holdout_overlap_rows","training_rows_by_source","calibration","holdout_groups","evaluation"):
            if k in d: print(json.dumps({k:d[k]}, ensure_ascii=False, indent=2))
    except Exception as e: print(f"Metadata parse error: {type(e).__name__}")
print("\nModel artifacts (size + SHA256):")
for base in (Path("models"), Path("models/frozen")):
    if base.exists():
        for p in sorted(base.glob("*.joblib")):
            h=hashlib.sha256()
            try:
                with p.open("rb") as f:
                    for b in iter(lambda:f.read(1024*1024), b""): h.update(b)
                print(f"{p}\tbytes={p.stat().st_size}\tsha256={h.hexdigest()}")
            except OSError as e: print(f"{p}\tread_error={type(e).__name__}")
print("\nDataset inventory (filenames + sizes only):")
for base in map(Path, ("dataset/raw","dataset/processed","dataset/tests","dataset/candidates")):
    if base.exists():
        for p in sorted(base.glob("*")):
            if p.is_file(): print(f"{p}\tbytes={p.stat().st_size}")
PY
}

runtime() {
  section "RUNTIME / LISTENERS"
  echo "-- Relevant processes --"
  pgrep -af 'uvicorn|promptshield|ollama' || true
  echo "-- Listening TCP sockets --"
  ss -lntp 2>&1 || true
  echo "No API probe is performed."
}

tests() {
  section "TEST INVENTORY (not executed)"
  find tests -maxdepth 2 -type f \( -name 'test_*.py' -o -name '*_test.py' \) -print 2>/dev/null | sort || true
  echo "-- Test functions/classes --"
  grep -RInE '^[[:space:]]*(async[[:space:]]+)?def test_|^[[:space:]]*class Test' tests --include='*.py' 2>/dev/null || true
  echo "Tests are not run by this script."
}

case "$PHASE" in
 all) inventory; code_scan; deps; ml; runtime; tests ;;
 inventory) inventory ;;
 code) code_scan ;;
 deps) deps ;;
 ml) ml ;;
 runtime) runtime ;;
 tests) tests ;;
esac
printf '\nReport saved: %s\n' "$REPORT"
