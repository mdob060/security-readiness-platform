#!/usr/bin/env bash
# =============================================================================
#  AEGIS Sentinel — one-file launcher for Kali / Debian / Ubuntu (no Docker).
#
#  WHAT IT DOES
#    1. Prepares an isolated Python environment (.venv) and installs the deps.
#    2. Starts the whole platform in-process: 3 gateways + load balancer,
#       origin, 2 CDN edges, BFT monitor and the vulnerable demo app.
#    3. Waits until it is healthy, prints the admin password, opens the browser.
#
#  HOW TO RUN  (from inside the extracted project folder)
#       bash start-aegis-kali.sh
#    …or make it clickable:  chmod +x start-aegis-kali.sh  then double-click.
#
#  Stop it any time with Ctrl+C in this window — everything shuts down cleanly.
#  No Docker, no root required. Internet is needed only the first time (deps).
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

# Load .env (if present) so ANTHROPIC_API_KEY and other settings reach the platform.
if [[ -f "$ROOT/.env" ]]; then set -a; . "$ROOT/.env"; set +a; fi

PORT="${AEGIS_PORT:-8080}"             # override: AEGIS_PORT=9000 bash start-aegis-kali.sh
GATEWAYS="${AEGIS_GATEWAYS:-3}"        # lighter/faster on a small VM: AEGIS_GATEWAYS=1 bash start-aegis-kali.sh
URL="http://127.0.0.1:${PORT}"

c()    { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
ok()   { printf '\033[1;32m[ok]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\n\033[1;31m[x] %s\033[0m\n' "$*" >&2; exit 1; }

# root on Kali default shell has no sudo; make `sudo` a no-op there
if [[ ${EUID:-$(id -u)} -eq 0 ]] && ! command -v sudo >/dev/null 2>&1; then sudo() { "$@"; }; fi

[[ -f "$ROOT/scripts/run_local.py" ]] || die "Run this from inside the AEGIS project folder (scripts/run_local.py not found)."

# ----------------------------------------------------------------- 1. Python --
command -v python3 >/dev/null 2>&1 || { c "Installing Python 3"; sudo apt-get update -y && sudo apt-get install -y python3 python3-pip; }
if ! python3 -c 'import venv' >/dev/null 2>&1; then
  c "Installing python3-venv (sudo password may be requested)"
  sudo apt-get update -y || true
  sudo apt-get install -y python3-venv python3-full || true
fi

# ----------------------------------------------------------- 2. venv + deps ---
VENV="$ROOT/.venv"
PY="$VENV/bin/python"
if [[ ! -x "$PY" ]]; then
  c "Creating isolated environment (.venv)"
  python3 -m venv "$VENV" || die "Could not create the virtual environment. Try: sudo apt install -y python3-venv"
fi

STAMP="$VENV/.deps-ok"
WANT="$(md5sum requirements.txt | cut -d' ' -f1)"
if [[ "$(cat "$STAMP" 2>/dev/null || true)" != "$WANT" ]]; then
  c "Installing dependencies (first time only — a couple of minutes)"
  "$PY" -m pip install --quiet --upgrade pip
  "$PY" -m pip install --quiet -r requirements.txt || die "Dependency install failed — check your internet connection, then run this script again."
  echo "$WANT" > "$STAMP"
  ok "Dependencies ready"
else
  ok "Dependencies already installed"
fi

# ------------------------------------------------------------- 3. launch -----
LOG="$ROOT/data/run-kali.log"
mkdir -p "$ROOT/data"
c "Starting AEGIS (${GATEWAYS} gateway(s), load balancer, CDN, monitor)…"
"$PY" scripts/run_local.py --port "$PORT" --gateways "$GATEWAYS" >"$LOG" 2>&1 &
APP_PID=$!

cleanup() {
  trap - INT TERM EXIT                       # don't re-enter
  printf '\n'; c "Stopping AEGIS"
  kill -TERM "$APP_PID" 2>/dev/null || true  # ask run_local to shut its children
  pkill -TERM -P "$APP_PID" 2>/dev/null || true   # and signal the gateway/edge processes directly
  for _ in $(seq 1 10); do kill -0 "$APP_PID" 2>/dev/null || break; sleep 1; done
  pkill -KILL -P "$APP_PID" 2>/dev/null || true   # force-stop anything still lingering
  kill -KILL "$APP_PID" 2>/dev/null || true
  wait "$APP_PID" 2>/dev/null || true
  ok "Stopped."
}
trap cleanup INT TERM EXIT

# wait for health (up to ~120s)
ready=""
for _ in $(seq 1 120); do
  if ! kill -0 "$APP_PID" 2>/dev/null; then warn "The platform exited while starting — last log lines:"; tail -n 25 "$LOG" >&2; die "Startup failed. Full log: $LOG"; fi
  if curl -fsS --noproxy '*' -m 2 "$URL/healthz" >/dev/null 2>&1 || curl -fsS --noproxy '*' -m 2 "$URL/" >/dev/null 2>&1; then ready=1; break; fi
  sleep 1
done
[[ -n "$ready" ]] || { tail -n 25 "$LOG" >&2; die "AEGIS did not become ready in time. Full log: $LOG"; }

# admin password (generated on first run)
PWF="$ROOT/data/initial_admin_password.txt"
for _ in $(seq 1 20); do [[ -s "$PWF" ]] && break; sleep 1; done
PASS="$(cat "$PWF" 2>/dev/null || echo '(see data/initial_admin_password.txt)')"
IP="$(hostname -I 2>/dev/null | awk '{print $1}')"

if [[ -n "${ANTHROPIC_API_KEY:-}" || -n "${ANTHROPIC_AUTH_TOKEN:-}" ]]; then
  AI="Claude connected ✓  (model ${AEGIS_AGENT_MODEL:-claude-opus-5-5}) — AI agent & triage are live"
else
  AI="rules mode (no key). To enable Claude: add  ANTHROPIC_API_KEY=sk-ant-...  to .env, then restart"
fi

cat <<EOF

=====================================================================
  AEGIS Sentinel is running 🛡️        منصة AEGIS تعمل الآن
---------------------------------------------------------------------
  Open in browser : ${URL}
  From a phone     : http://${IP:-<this-machine-ip>}:${PORT}   (same Wi-Fi)
  Username (اسم المستخدم) : admin
  Password (كلمة المرور)  : ${PASS}
  AI / Agent       : ${AI}
---------------------------------------------------------------------
  Try the attack demo : (new terminal)  $VENV/bin/python scripts/redteam_demo.py
  Live self-test      : (new terminal)  $VENV/bin/python scripts/verify.py --password '$PASS'
  Log file            : $LOG
---------------------------------------------------------------------
  Leave this window open. Press Ctrl+C here to stop AEGIS.
  اترك هذه النافذة مفتوحة. اضغط Ctrl+C لإيقاف المنصّة.
=====================================================================
EOF

# open the browser (best effort; WSL-aware)
if grep -qi microsoft /proc/version 2>/dev/null; then
  (cmd.exe /c start "$URL" >/dev/null 2>&1 &) || true
else
  for opener in xdg-open gio open; do command -v "$opener" >/dev/null 2>&1 && { ("$opener" "$URL" >/dev/null 2>&1 &) ; break; }; done
  command -v xdg-open >/dev/null 2>&1 || for b in chromium firefox firefox-esr google-chrome brave-browser; do command -v "$b" >/dev/null 2>&1 && { ("$b" "$URL" >/dev/null 2>&1 &); break; }; done
fi

# keep the launcher in the foreground; the trap above fires within ~1s of Ctrl+C
while kill -0 "$APP_PID" 2>/dev/null; do sleep 1; done
