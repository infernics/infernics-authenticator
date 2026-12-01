# Initial validation record

Date: 2026-12-01

## Passed checks

- Kotlin/JVM production sources compile with the locally available Kotlin compiler 1.9.0.
- OTP core: HOTP RFC 4226 — 10/10 vectors.
- OTP core: TOTP RFC 6238 — 18/18 vectors across HMAC-SHA1, HMAC-SHA256 and HMAC-SHA512.
- Base32 decode/encode, whitespace/hyphen normalization, malformed input rejection.
- Bouncy Castle Argon2id implementation matches the RFC 9106 section 5.3 conformance vector.
- Vault create/unlock, binary envelope round-trip, empty payload, wrong-password rejection, session payload update, password re-wrap, tamper detection, invalid KDF bounds, truncation and trailing-byte rejection.
- XML resources parse successfully.
- Linux bootstrap shell passes `bash -n`.
- Manifest contains no declared Android permissions; Android backup and device-transfer backup are disabled.

The 15 JVM test methods in `core/*/src/test` were compiled and invoked by a local manual test runner. For this isolated execution environment, the manual compile used the installed Bouncy Castle 1.80 JAR; the Gradle project pins Bouncy Castle 1.87.

## Not yet verified

- `:core:otp:test` and `:core:crypto:test` through Gradle itself.
- Android `:app:assembleDebug`, APK installation, emulator and physical-device behavior.
- Runtime behavior on Android 8–16.
- The Gradle dependency resolution against the pinned remote versions.

Reason: the working container has no Android SDK or Gradle installation and cannot resolve external package hosts. The source/JVM core tests were still compiled and executed locally without those tools.
