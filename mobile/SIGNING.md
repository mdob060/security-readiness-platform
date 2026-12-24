# Signing the AEGIS Responder Android app

A release APK/AAB must be signed before it can be installed outside debugging or
uploaded to Google Play. AEGIS supports two signing paths; both keep the key and
its password out of Git.

## Quick path — one command

On a machine with the Android SDK (or that can download it), from `mobile/`:

```bash
bash build-apk.sh --release
```

On first run this creates an EC (secp256r1) upload key in `~/.aegis/responder-release.jks`
with a random password in `~/.aegis/responder-release.pass`, builds a **signed**
`app-release.apk` and a Play **`app-release.aab`**, verifies the APK signature with
`apksigner`, and copies both into `mobile/dist/`.

> Keep `~/.aegis/responder-release.jks` safe and backed up. Google Play requires
> every future update to be signed with the **same** key; losing it means you can
> no longer update the app under the same listing.

## Gradle path — `keystore.properties`

For CI or signing from Android Studio / Gradle directly, copy
`android/keystore.properties.example` to `android/keystore.properties`, point it at
your keystore, then:

```bash
npm run build && npx cap sync android
cd android && ./gradlew assembleRelease bundleRelease
```

`app/build.gradle` reads the keystore from `AEGIS_KEYSTORE*` environment variables
first, then from `keystore.properties`. A debug build needs neither.

## Verifying a signed APK

```bash
$ANDROID_HOME/build-tools/<ver>/apksigner verify --print-certs \
  dist/AEGIS-Responder-4.0.0-release.apk
```

It should print `Verified using v2 scheme: true` and the signer certificate.

## Environment note

This repository's cloud build container has `java`/`keytool` but **no Android SDK**,
and `dl.google.com` is network-blocked there, so `assembleRelease` cannot run in that
container — the keystore generation and the Gradle signing wiring are verified, but
the actual APK compile must run on a developer machine or CI runner that has the
Android SDK. The commands above are exactly what that machine runs.
