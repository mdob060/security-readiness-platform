#!/usr/bin/env bash
# Build dist/AEGIS-v4-kali.run: ONE self-extracting file = project zip + Kali installer (+ checksums).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p dist
git archive --format=zip --prefix=security-readiness-platform/ -o dist/AEGIS-v4.0.0-source.zip HEAD
cp scripts/kali_install.sh dist/kali_install.sh
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cp dist/AEGIS-v4.0.0-source.zip "${KALI_INSTALL:-scripts/kali_install.sh}" "$T/"
mv "$T/$(basename "${KALI_INSTALL:-kali_install.sh}")" "$T/kali_install.sh" 2>/dev/null || true
(cd "$T" && sha256sum AEGIS-v4.0.0-source.zip kali_install.sh > SHA256SUMS && tar -cf bundle.tar AEGIS-v4.0.0-source.zip kali_install.sh SHA256SUMS)
OUT="${OUT:-dist/AEGIS-v4-kali.run}"
{ cat packaging/run_header.sh; base64 -w 76 "$T/bundle.tar"; } > "$OUT"
chmod +x "$OUT"
echo "built $OUT ($(du -h "$OUT" | cut -f1))"
