#!/usr/bin/env bash
# Remove every OLD AEGIS install from this Kali machine before installing v4.
# Only touches things named aegis* / security-readiness* - it lists everything first and asks.
#   bash scripts/clean_old_versions.sh          # interactive
#   bash scripts/clean_old_versions.sh --yes    # no questions
#   KEEP=/path/to/current/checkout bash scripts/clean_old_versions.sh   (never deleted)
set -uo pipefail
YES=0; [[ "${1:-}" == "--yes" ]] && YES=1
KEEP="$(readlink -f "${KEEP:-$(dirname "$0")/..}")"
SUDO=""; [[ $EUID -ne 0 ]] && SUDO="sudo"
c() { printf '\033[1;36m%s\033[0m\n' "$*"; }
ask() { [[ $YES == 1 ]] && return 0; read -r -p "$1 [y/N] " a; [[ "$a" =~ ^[YyنY]$ ]]; }

DOCKER=""
if command -v docker >/dev/null; then
  if docker info >/dev/null 2>&1; then DOCKER="docker"
  elif [[ -n $SUDO ]] && $SUDO docker info >/dev/null 2>&1; then DOCKER="$SUDO docker"
  else $SUDO systemctl start docker 2>/dev/null && sleep 2 && $SUDO docker info >/dev/null 2>&1 && DOCKER="$SUDO docker"; fi
fi

c "== 1) Docker containers / images / volumes / networks of old AEGIS versions"
if [[ -n $DOCKER ]]; then
  CT=$($DOCKER ps -a --format '{{.ID}} {{.Names}} {{.Image}}' | grep -Ei 'aegis|security-readiness' || true)
  IM=$($DOCKER images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep -Ei '^(aegis|security-readiness)' | grep -v ':4\.0\.0 ' || true)
  VO=$($DOCKER volume ls --format '{{.Name}}' | grep -Ei 'aegis|security-readiness' || true)
  NE=$($DOCKER network ls --format '{{.Name}}' | grep -Ei 'aegis|security-readiness' || true)
  printf 'containers:\n%s\nimages:\n%s\nvolumes:\n%s\nnetworks:\n%s\n' "${CT:-  -}" "${IM:-  -}" "${VO:-  -}" "${NE:-  -}"
  if [[ -n "$CT$IM$VO$NE" ]] && ask "Delete these Docker objects (old databases in the volumes are lost)?"; then
    [[ -n $CT ]] && $DOCKER rm -f $(awk '{print $1}' <<<"$CT") >/dev/null
    [[ -n $VO ]] && $DOCKER volume rm -f $VO >/dev/null
    [[ -n $NE ]] && $DOCKER network rm $NE >/dev/null 2>&1
    [[ -n $IM ]] && $DOCKER rmi $(awk '{print $1}' <<<"$IM") >/dev/null
    $DOCKER image prune -f >/dev/null
    echo "   removed."
  fi
else
  echo "   docker not available / daemon not running - skipped"
fi

c "== 2) Installed .deb package (aegis) and its desktop/systemd pieces"
if dpkg -s aegis >/dev/null 2>&1; then
  dpkg -s aegis | grep -E '^Version'
  if ask "Remove the installed aegis package (and the aegis-shield firewall table)?"; then
    $SUDO systemctl disable --now aegis-shield 2>/dev/null
    $SUDO apt-get purge -y aegis
  fi
else
  echo "   not installed"
fi
$SUDO nft list table inet aegis_shield >/dev/null 2>&1 && { ask "Delete leftover nftables table inet aegis_shield?" && $SUDO nft delete table inet aegis_shield; }

c "== 3) Old folders, zips, debs and APKs (searched in \$HOME, /opt, /tmp)"
mapfile -t FOUND < <(find "$HOME" /opt /tmp -maxdepth 4 \( -iname 'security-readiness*' -o -iname 'aegis_*.deb' -o -iname 'aegis-v*.zip' \
  -o -iname 'AEGIS*.zip' -o -iname 'AEGIS-Responder*.apk' -o -path "$HOME/.local/share/aegis" \) \
  ! -iname '*4.0.0*' ! -iname 'AEGIS-v4*' 2>/dev/null \
  | while read -r f; do r=$(readlink -f "$f"); [[ "$r" == "$KEEP" || "$r" == "$KEEP"/* || "$KEEP" == "$r"/* ]] || echo "$r"; done | sort -u)
if ((${#FOUND[@]})); then
  printf '   %s\n' "${FOUND[@]}"
  echo "   (kept: $KEEP)"
  if ask "Delete all of the above?"; then
    for f in "${FOUND[@]}"; do rm -rf -- "$f" 2>/dev/null || $SUDO rm -rf -- "$f"; done
    echo "   removed."
  fi
else
  echo "   nothing found"
fi

c "== 4) Old Android app on a connected phone (optional)"
if command -v adb >/dev/null && adb get-state >/dev/null 2>&1 && adb shell pm list packages | grep -q com.aegis.responder; then
  ask "Uninstall the old AEGIS Responder from the connected phone?" && adb uninstall com.aegis.responder
else
  echo "   no phone connected via adb (uninstall it from the phone's settings if present)"
fi
c "Done. Install v4:  sudo apt install ./aegis_4.0.0_all.deb   (or: make up  inside the v4 folder)"
