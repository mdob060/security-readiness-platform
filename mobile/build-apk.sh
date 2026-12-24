#!/usr/bin/env bash
# Build the AEGIS Responder Android APK on Kali / Debian / Ubuntu.
#   bash build-apk.sh            -> debug APK  (installable directly, fastest)
#   bash build-apk.sh --release  -> signed release APK (keystore created once in ~/.aegis/)
# Everything it downloads lives under ~/Android/Sdk and ~/.aegis - no system Android install needed.
set -euo pipefail
cd "$(dirname "$0")"
MODE=debug; [[ "${1:-}" == "--release" ]] && MODE=release
VER=4.0.0
SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
CMDLINE_URL="https://dl.google.com/android/repository/commandlinetools-linux-13114758_latest.zip"
say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
need_sudo() { if [[ $EUID -eq 0 ]]; then "$@"; else sudo "$@"; fi; }

# 1) JDK 21 (required by Android Gradle Plugin / Capacitor 9)
if ! java -version 2>&1 | grep -qE 'version "(2[1-9]|[3-9][0-9])'; then
  say "Installing OpenJDK 21"
  need_sudo apt-get update -y
  need_sudo apt-get install -y openjdk-21-jdk-headless unzip curl || need_sudo apt-get install -y default-jdk-headless unzip curl
fi
export JAVA_HOME="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")}"

# 2) Node.js >= 24 (Capacitor CLI requirement) - fetched through npm if the system one is older
NODE_MAJOR=$(node -v 2>/dev/null | sed -E 's/v([0-9]+).*/\1/' || echo 0)
if [[ "${NODE_MAJOR:-0}" -lt 24 ]]; then
  command -v npm >/dev/null || { say "Installing nodejs + npm"; need_sudo apt-get install -y nodejs npm; }
  say "Using Node 24 from npm (system node is v${NODE_MAJOR})"
  N24="$(dirname "$(npx -y -p node@24 which node)")"
  export PATH="$N24:$PATH"
fi
node -v

# 3) Android SDK (command-line tools, platform, build-tools)
if [[ ! -x "$SDK/cmdline-tools/latest/bin/sdkmanager" ]]; then
  say "Downloading Android command-line tools into $SDK"
  mkdir -p "$SDK/cmdline-tools" && tmp=$(mktemp -d)
  curl -fL --retry 3 -o "$tmp/cmdline.zip" "$CMDLINE_URL"
  unzip -q "$tmp/cmdline.zip" -d "$tmp" && rm -rf "$SDK/cmdline-tools/latest" && mv "$tmp/cmdline-tools" "$SDK/cmdline-tools/latest"
  rm -rf "$tmp"
fi
export ANDROID_HOME="$SDK" ANDROID_SDK_ROOT="$SDK"
export PATH="$SDK/cmdline-tools/latest/bin:$SDK/platform-tools:$PATH"
API=$(sed -nE 's/.*compileSdkVersion *= *([0-9]+).*/\1/p' android/variables.gradle)
say "Installing SDK platform android-$API + build-tools"
yes | sdkmanager --licenses >/dev/null || true
BT=$(sdkmanager --list 2>/dev/null | sed -nE "s/^ *build-tools;(${API}\.[0-9.]+) .*/\1/p" | sort -V | tail -1)
sdkmanager "platform-tools" "platforms;android-$API" "build-tools;${BT:-$API.0.0}" >/dev/null

# 4) Web layer -> Android project
say "Building the app (React + Capacitor)"
npm ci --no-audit --no-fund || npm install --no-audit --no-fund
npm run build
npx cap sync android
echo "sdk.dir=$SDK" > android/local.properties

# 5) Gradle
cd android
chmod +x gradlew
if [[ $MODE == release ]]; then
  KS="$HOME/.aegis/responder-release.jks"; PASSF="$HOME/.aegis/responder-release.pass"
  if [[ ! -f "$KS" ]]; then
    say "Creating release keystore $KS (keep it - updates must be signed with the same key)"
    mkdir -p "$HOME/.aegis" && chmod 700 "$HOME/.aegis"
    head -c 24 /dev/urandom | base64 | tr -d '/+=' > "$PASSF" && chmod 600 "$PASSF"
    keytool -genkeypair -keystore "$KS" -alias aegis -keyalg EC -groupname secp256r1 -validity 9125 \
      -storepass "$(cat "$PASSF")" -keypass "$(cat "$PASSF")" -dname "CN=AEGIS Responder, O=AEGIS, C=SA"
  fi
  export AEGIS_KEYSTORE="$KS" AEGIS_KEYSTORE_PASS="$(cat "$PASSF")"
  ./gradlew --no-daemon assembleRelease bundleRelease
  SRC=app/build/outputs/apk/release/app-release.apk
  # Verify the APK signature with apksigner (part of build-tools).
  APKSIGNER=$(find "$SDK/build-tools" -name apksigner 2>/dev/null | sort -V | tail -1)
  if [[ -n "$APKSIGNER" ]]; then
    say "Verifying APK signature"
    "$APKSIGNER" verify --verbose --print-certs "android/$SRC" | grep -iE "Verified|Signer #1 certificate (DN|SHA-256)" || true
  fi
  # Copy the Play Store bundle alongside the APK.
  AAB=app/build/outputs/bundle/release/app-release.aab
  [[ -f "android/$AAB" ]] && { mkdir -p ../dist; cp "android/$AAB" "../dist/AEGIS-Responder-$VER-release.aab"; }
else
  ./gradlew --no-daemon assembleDebug
  SRC=app/build/outputs/apk/debug/app-debug.apk
fi
cd ..
mkdir -p ../dist
OUT="../dist/AEGIS-Responder-$VER-$MODE.apk"
cp "android/$SRC" "$OUT"
say "APK ready: $(readlink -f "$OUT")"
echo "Install on a phone with USB debugging:  adb install -r \"$OUT\""
echo "Or copy the file to the phone and open it (allow 'install unknown apps')."
