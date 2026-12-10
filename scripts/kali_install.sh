#!/usr/bin/env bash
# AEGIS v4 - one-shot install & run on Kali Linux.
# Put this file next to AEGIS-v4.0.0-source.zip (e.g. ~/Downloads) and run:
#     bash kali_install.sh
# It: installs Docker + Compose v2, unpacks the project to ~/security-readiness-platform,
# removes old AEGIS versions, starts the platform (3 gateways + PostgreSQL) and opens the browser.
set -euo pipefail
c() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
die() { printf '\n\033[1;31m[x] %s\033[0m\n' "$*"; exit 1; }
# works as a normal user (with sudo) or directly as root (Kali default root shell)
if [[ $EUID -eq 0 ]] && ! command -v sudo >/dev/null; then sudo() { "$@"; }; fi

HERE="$(cd "$(dirname "$0")" && pwd)"
DEST="$HOME/security-readiness-platform"

# 1) find the project zip (or use the folder this script already lives in)
ZIP=""
for d in "$HERE" "$PWD" "$HOME/Downloads" "$HOME/التنزيلات" "$HOME"; do
  f=$(ls -t "$d"/AEGIS-v4*source*.zip 2>/dev/null | head -1 || true)
  [[ -n $f ]] && { ZIP="$f"; break; }
done
if [[ -z $ZIP ]]; then  # anywhere in the home folder / Desktop / USB (e.g. "AEGIS-v4.0.0-source (1).zip")
  ZIP=$(find "$HOME" /media /mnt -maxdepth 4 -iname 'AEGIS-v4*source*.zip' 2>/dev/null | head -1 || true)
fi
if [[ -z $ZIP && -f "$HERE/../docker-compose.yml" ]]; then DEST="$(cd "$HERE/.." && pwd)"; fi
[[ -z $ZIP && ! -f "$DEST/docker-compose.yml" ]] && die "AEGIS-v4.0.0-source.zip not found. Put it in ~/Downloads next to this script."

# 2) system packages
c "Installing Docker, Compose v2 and tools (sudo password may be asked)"
sudo apt-get update -y || true
sudo apt-get install -y docker.io unzip make curl python3 python3-cryptography
docker compose version >/dev/null 2>&1 || sudo docker compose version >/dev/null 2>&1 || \
  sudo apt-get install -y docker-compose-v2 || sudo apt-get install -y docker-compose-plugin || sudo apt-get install -y docker-compose
sudo docker compose version >/dev/null 2>&1 || die "Docker Compose v2 could not be installed (try: sudo apt install docker-compose)"
sudo systemctl enable --now docker 2>/dev/null || sudo service docker start 2>/dev/null || true
[[ $EUID -ne 0 ]] && sudo usermod -aG docker "${USER:-$(id -un)}" || true

# 3) unpack (replaces any previous copy of the folder)
if [[ -n $ZIP ]]; then
  c "Unpacking $(basename "$ZIP") -> $DEST"
  if [[ -d $DEST ]]; then
    (cd "$DEST" && sudo docker compose down 2>/dev/null || true)
    rm -rf "$DEST" 2>/dev/null || sudo rm -rf "$DEST"
  fi
  tmp=$(mktemp -d) && unzip -q "$ZIP" -d "$tmp" && mv "$tmp/security-readiness-platform" "$DEST" && rm -rf "$tmp"
fi
cd "$DEST"

# 4) remove older AEGIS versions (only aegis*/security-readiness* names; this folder is kept)
c "Removing old AEGIS versions"
KEEP="$DEST" bash scripts/clean_old_versions.sh --yes || true

# 5) keys, .env and start
c "Generating keys and starting AEGIS (first build takes 2-5 minutes)"
mkdir -p data/origin
python3 scripts/generate_keys.py
if ! sudo docker compose up --build -d; then
  # Docker Hub limits anonymous pulls (HTTP 429): retry through Google's public mirror of the same images
  c "Docker Hub refused - retrying through mirror.gcr.io"
  grep -q '^AEGIS_REGISTRY=' .env 2>/dev/null || echo 'AEGIS_REGISTRY=mirror.gcr.io/library' >> .env
  sudo docker compose up --build -d || die "Docker build failed - check your internet connection and run: bash kali_install.sh again"
fi

c "Waiting for the platform"
for i in $(seq 1 90); do
  curl -fs --noproxy '*' http://127.0.0.1:8080/api/cluster/ping >/dev/null 2>&1 && break; sleep 2
done
curl -fs --noproxy '*' http://127.0.0.1:8080/api/cluster/ping >/dev/null || { sudo docker compose ps; die "Not up yet - check: sudo docker compose logs gw-1"; }
for i in $(seq 1 30); do [[ -s data/initial_admin_password.txt ]] && break; sleep 1; done
PASS=$(sudo cat data/initial_admin_password.txt 2>/dev/null || sudo docker compose logs gw-1 | grep -m1 "initial superadmin" || true)
IP=$(hostname -I 2>/dev/null | awk '{print $1}')

sudo docker compose ps --format 'table {{.Name}}\t{{.Status}}'

c "Live verification: testing every part of the running platform"
sleep 5
VERIFY="see results/"
if python3 scripts/verify.py --password "$PASS"; then VERIFY="ALL CHECKS PASSED"; else VERIFY="some checks failed - see results/verify-*.md"; fi
cat <<EOF

=====================================================================
  AEGIS v4 is running
  Web app:   http://localhost:8080        (from a phone: http://$IP:8080)
  Username:  admin
  Password:  $PASS
  Folder:    $DEST
  Self-test: $VERIFY
---------------------------------------------------------------------
  Stop:          cd $DEST && sudo docker compose down
  Start again:   cd $DEST && sudo docker compose up -d
  Failover demo: cd $DEST && make drill   (then: make restore)
  Test again:    cd $DEST && make verify
  Attack demo:   cd $DEST && make redteam   (fires real attacks; watch AEGIS block them)
  Android APK:   cd $DEST && make apk
=====================================================================
EOF
if grep -qi microsoft /proc/version 2>/dev/null; then
  (cmd.exe /c start http://localhost:8080 >/dev/null 2>&1 &) || true   # WSL: open in the Windows browser
else
  command -v xdg-open >/dev/null && (xdg-open http://localhost:8080 >/dev/null 2>&1 &) || true
fi
