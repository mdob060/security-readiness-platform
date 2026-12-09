#!/usr/bin/env bash
# Build dist/aegis_<version>_all.deb: AEGIS Sentinel as a Kali/Debian desktop application.
#   bash packaging/build_deb.sh
#   sudo apt install ./dist/aegis_4.0.0_all.deb
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER="${VERSION:-4.0.0}"
OUT="$ROOT/dist"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/aegis_${VER}_all"

mkdir -p "$PKG/DEBIAN" "$PKG/opt/aegis" "$PKG/usr/bin" "$PKG/usr/share/applications" \
         "$PKG/usr/share/icons/hicolor/scalable/apps" "$PKG/usr/share/icons/hicolor/512x512/apps" \
         "$PKG/usr/share/icons/hicolor/192x192/apps" "$PKG/usr/share/doc/aegis"

# application files: everything git tracks (+ new files), never keys/data/.env/node_modules
cd "$ROOT"
git ls-files -co --exclude-standard -z \
  | grep -zvE '^(keys/|data/|results/|dist/|\.env|web/node_modules/|mobile/|\.github/|tests/e2e/.*\.png)' \
  | while IFS= read -r -d '' f; do [ -e "$f" ] && printf '%s\0' "$f"; done \
  | xargs -0 tar -cf - | tar -C "$PKG/opt/aegis" -xf -
find "$PKG/opt/aegis" -name __pycache__ -prune -exec rm -rf {} +

install -m 0755 packaging/aegis "$PKG/usr/bin/aegis"
mkdir -p "$PKG/lib/systemd/system"
install -m 0644 packaging/aegis-shield.service "$PKG/lib/systemd/system/aegis-shield.service"
install -m 0644 packaging/aegis.desktop "$PKG/usr/share/applications/aegis.desktop"
install -m 0644 web/public/icons/app-icon.svg "$PKG/usr/share/icons/hicolor/scalable/apps/aegis.svg"
install -m 0644 web/public/icons/icon-512.png "$PKG/usr/share/icons/hicolor/512x512/apps/aegis.png"
install -m 0644 web/public/icons/icon-192.png "$PKG/usr/share/icons/hicolor/192x192/apps/aegis.png"
install -m 0644 README.md docs/KALI_SETUP.md "$PKG/usr/share/doc/aegis/"

SIZE=$(du -sk "$PKG" | cut -f1)
cat > "$PKG/DEBIAN/control" <<CTL
Package: aegis
Version: $VER
Section: net
Priority: optional
Architecture: all
Installed-Size: $SIZE
Depends: python3 (>= 3.10), python3-cryptography, curl, iproute2, nftables
Recommends: docker.io | docker-ce, docker-compose-plugin | docker-compose, chromium, libnotify-bin, policykit-1 | pkexec
Maintainer: Mohamed Ahmed Ammar Dob <noreply@aegis.local>
Homepage: https://github.com/mdob060/security-readiness-platform
Description: AEGIS Sentinel - zero-trust multi-tenant security platform
 Protects organizations and their networks: three gateways behind HAProxy with
 automatic failover (gw-1 active, gw-2 / gw-3 standby), WAF with virtual
 patching, vulnerability and network scanner with auto-fix, SOC agent,
 zero-trust multi-CDN verification and an nftables host shield.
 Graduation project 2027.
CTL

cat > "$PKG/DEBIAN/postinst" <<'POST'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  command -v systemctl >/dev/null 2>&1 && systemctl enable --now docker >/dev/null 2>&1 || true
  U="${SUDO_USER:-}"
  if [ -n "$U" ] && [ "$U" != "root" ] && getent group docker >/dev/null; then
    usermod -aG docker "$U" || true
    echo "AEGIS: $U was added to the 'docker' group (log out and back in once)."
  fi
  command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload || true
  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q || true
  command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q /usr/share/icons/hicolor || true
  echo "AEGIS installed: open 'AEGIS Sentinel' from the applications menu, or run: aegis"
fi
exit 0
POST
cat > "$PKG/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
# stop the host shield and remove its kernel firewall table
command -v systemctl >/dev/null 2>&1 && systemctl disable --now aegis-shield >/dev/null 2>&1 || true
command -v nft >/dev/null 2>&1 && nft delete table inet aegis_shield 2>/dev/null || true
exit 0
PRERM
chmod 0755 "$PKG/DEBIAN/postinst" "$PKG/DEBIAN/prerm"

mkdir -p "$OUT"
dpkg-deb --root-owner-group --build "$PKG" "$OUT/aegis_${VER}_all.deb" >/dev/null
echo "built $OUT/aegis_${VER}_all.deb ($(du -h "$OUT/aegis_${VER}_all.deb" | cut -f1))"
