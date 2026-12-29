#!/usr/bin/env bash
# Start PromptShield AI locally (FastAPI + Ollama if needed).
# Does not install packages, pull models, edit .env, or expose the API to the LAN.
set -Eeuo pipefail

ROOT="${PROMPTSHIELD_ROOT:-$HOME/promptshield-ai}"
VENV="$ROOT/.venv"
PYTHON="$VENV/bin/python"
UVICORN="$VENV/bin/uvicorn"
HOST="${PROMPTSHIELD_HOST:-127.0.0.1}"
PORT="${PROMPTSHIELD_PORT:-8000}"
OLLAMA_URL="${OLLAMA_BASE_URL:-http://127.0.0.1:11434}"
LOG_DIR="$ROOT/logs"
OLLAMA_LOG="$LOG_DIR/ollama-launch.log"
OLLAMA_PIDFILE="$LOG_DIR/ollama-launch.pid"
STARTED_OLLAMA=0
OLLAMA_PID=""

say() { printf '[PromptShield] %s\n' "$*"; }
die() { printf '[PromptShield] ERROR: %s\n' "$*" >&2; exit 1; }

cleanup() {
  if [[ "$STARTED_OLLAMA" == 1 && -n "$OLLAMA_PID" ]] && kill -0 "$OLLAMA_PID" 2>/dev/null; then
    say "Stopping Ollama started by this launcher (PID $OLLAMA_PID)"
    kill "$OLLAMA_PID" 2>/dev/null || true
    wait "$OLLAMA_PID" 2>/dev/null || true
    rm -f "$OLLAMA_PIDFILE"
  fi
}
trap cleanup EXIT INT TERM

[[ -d "$ROOT" ]] || die "Project directory not found: $ROOT"
[[ -x "$PYTHON" ]] || die "Project virtualenv Python not found: $PYTHON"
[[ -x "$UVICORN" ]] || die "Uvicorn not found in project virtualenv. No packages were installed."
[[ -f "$ROOT/app/main.py" ]] || die "Expected FastAPI entrypoint missing: app/main.py"

mkdir -p "$LOG_DIR"

# Refuse to launch a second copy on the selected local port.
if "$PYTHON" - "$HOST" "$PORT" <<'PY'
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket()
try:
    s.bind((host, port))
except OSError:
    sys.exit(1)
finally:
    s.close()
PY
then
  :
else
  die "Cannot bind $HOST:$PORT (port is already occupied or unavailable). Check: ss -lntp | grep ':$PORT'"
fi

# Check whether Ollama is already serving. Never pull a model automatically.
if ! "$PYTHON" - "$OLLAMA_URL" <<'PY'
import sys, urllib.request
try:
    with urllib.request.urlopen(sys.argv[1].rstrip("/") + "/api/tags", timeout=2) as r:
        sys.exit(0 if r.status == 200 else 1)
except Exception:
    sys.exit(1)
PY
then
  if ! command -v ollama >/dev/null 2>&1; then
    die "Ollama is not reachable at $OLLAMA_URL and the ollama command is unavailable."
  fi
  say "Starting local Ollama service..."
  ollama serve >"$OLLAMA_LOG" 2>&1 &
  OLLAMA_PID=$!
  STARTED_OLLAMA=1
  printf '%s\n' "$OLLAMA_PID" > "$OLLAMA_PIDFILE"

  READY=0
  for _ in $(seq 1 30); do
    if "$PYTHON" - "$OLLAMA_URL" <<'PY'
import sys, urllib.request
try:
    with urllib.request.urlopen(sys.argv[1].rstrip("/") + "/api/tags", timeout=2) as r:
        sys.exit(0 if r.status == 200 else 1)
except Exception:
    sys.exit(1)
PY
    then READY=1; break; fi
    sleep 1
  done
  [[ "$READY" == 1 ]] || {
    tail -40 "$OLLAMA_LOG" 2>/dev/null || true
    die "Ollama did not become ready. See $OLLAMA_LOG"
  }
else
  say "Ollama is already available at $OLLAMA_URL"
fi

# Prepare the exact admin key before FastAPI starts.
ADMIN_KEY="$("$PYTHON" -c "import os,secrets,sys,importlib.util; from pathlib import Path; (importlib.util.find_spec(\"dotenv\") and __import__(\"dotenv\").load_dotenv(Path(sys.argv[1]) / \".env\")); key=os.getenv(\"ADMIN_API_KEY\", \"\"); print(key if key.strip() else secrets.token_urlsafe(32))" "$ROOT")"
export ADMIN_API_KEY="$ADMIN_KEY"
say "Admin dashboard: http://$HOST:$PORT/dashboard"
say "Admin API key: $ADMIN_API_KEY"
say "Starting FastAPI at http://$HOST:$PORT"
say "Frontend/dashboard routes depend on the project's FastAPI mounts."
say "Press Ctrl+C to stop the API."
cd "$ROOT"
"$UVICORN" app.main:app --host "$HOST" --port "$PORT" --proxy-headers
