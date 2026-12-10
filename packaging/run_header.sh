#!/usr/bin/env bash
# AEGIS v4 - ONE-FILE installer for Kali Linux (project + installer inside).
#   bash AEGIS-v4-kali.run
# Removes old AEGIS versions, installs Docker if needed, starts the platform, runs the self-test
# and prints the admin login.
set -euo pipefail
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
LINE=$(awk '/^__AEGIS_PAYLOAD_BELOW__$/{print NR+1; exit}' "$0")
tail -n +"$LINE" "$0" | base64 -d > "$TMP/bundle.tar" || { echo "file is damaged - download it again"; exit 1; }
tar -xf "$TMP/bundle.tar" -C "$TMP"
( cd "$TMP" && sha256sum -c --quiet SHA256SUMS ) || { echo "checksum mismatch - download it again"; exit 1; }
bash "$TMP/kali_install.sh"
exit 0
__AEGIS_PAYLOAD_BELOW__
