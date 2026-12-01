# Infernics Authenticator

**Private · Offline · Encrypted**

Standalone Android authenticator project. It is intentionally independent from Umbra while following the same local-first and security-focused product philosophy.

> **Development warning:** this is an early engineering build. Do not import or rely on real production OTP secrets yet. The cryptographic primitives and OTP algorithms have initial tests, but Android persistence, lifecycle handling, import/export adapters, and an independent security review are not complete.

## Project identity

- App: `Infernics Authenticator`
- Application ID / namespace: `infernics.authenticator`
- Initial version: `0.1.0`
- Minimum Android version: Android 8.0 (API 26)
- UI: Kotlin + Jetpack Compose + Material 3
- No account registration, cloud service, analytics SDK, or network permission in the initial manifest

## Modules

| Module | Responsibility | Status |
|---|---|---|
| `app` | Android entry point and Compose shell | Initial shell |
| `core:otp` | Base32, HOTP, TOTP | Implemented; RFC vectors included |
| `core:crypto` | Argon2id, AES-GCM, vault envelope, session keys | Initial implementation; JVM smoke-tested |
| `core:storage` | Atomic encrypted persistence | Planned |
| `core:backup` | Encrypted portable backup | Planned |
| `core:import` | `otpauth://` and vendor format adapters | Planned |
| `feature:*` | Accounts, unlock, settings and import UI | Planned |

## Cryptographic design (initial format v1)

1. Generate a random 256-bit vault data-encryption key (DEK).
2. Derive a 256-bit key-encryption key from the user passphrase using Argon2id v=19.
3. Default KDF cost: 64 MiB memory, 3 iterations, parallelism 1. The KDF metadata is stored with the envelope and authenticated as AES-GCM AAD.
4. Wrap the random DEK using AES-256-GCM with a fresh 96-bit nonce.
5. Encrypt the serialized vault payload using the DEK with a separate fresh 96-bit nonce.
6. On password change, re-wrap the same DEK under a fresh salt and wrapping nonce; the payload ciphertext does not need to be re-encrypted.
7. On vault lock, close the session and overwrite the session's in-memory DEK buffer.

KDF parameters from an untrusted vault are range-checked before Argon2id allocates memory. Initial accepted range: 32–128 MiB, 1–10 iterations, 1–4 lanes. A future release must benchmark defaults on supported low-end Android hardware and may tune the default while preserving per-vault metadata.

The binary `.infauth` envelope is versioned and length-bounded. It rejects truncated files, unexpected trailing bytes, unsupported versions, oversized payloads, and unreasonable KDF parameters.

## OTP implementation

- HOTP: RFC 4226.
- TOTP: RFC 6238, Unix time with T0=0.
- Algorithms: HMAC-SHA1, HMAC-SHA256, HMAC-SHA512.
- Digits: 6 or 8.
- TOTP period: configurable in the domain model, 30 seconds by default.
- Base32: RFC 4648, padding optional.

The OTP core intentionally has no Android dependency. Import parsing, issuer/label normalization and HOTP counter persistence will be implemented in later modules.

## Build

Requirements:

- JDK 22 (the build uses Gradle 8.14.8 and the Kotlin/JVM core targets Java 17 bytecode).
- Android SDK Platform 35 and Build Tools installed for APK builds.
- Network access to Google Maven and Maven Central for the first dependency resolution.

On Linux/macOS:

```bash
./gradlew :core:otp:test :core:crypto:test
./gradlew :app:assembleDebug
```

The bootstrap script uses a locally installed Gradle 8.14.8 when available. Otherwise, it downloads the official Gradle 8.14.8 binary distribution and checks its SHA-256 before execution. The standard wrapper JAR is not included in this initial source archive; Android Studio can use an installed Gradle, or a standard wrapper can be generated with `gradle wrapper --gradle-version 8.14.8` in an environment that already has Gradle installed.

## Current limitations

- Android app screen is a static development shell, not a functional authenticator UI.
- No production vault repository or Android Keystore integration is connected yet.
- No QR scanner or vendor import implementation yet.
- No encrypted backup UI or backup format yet.
- No biometric unlock or user-configurable timeout yet.
- No release signing configuration or release artifact yet.

## Security policy

Do not add internet permission, analytics, crash-reporting SDKs, ad SDKs, or cloud sync without a dedicated security review and explicit product decision. Never log passwords, OTP secrets, generated codes, decrypted vault content, or backup credentials.

See [`docs/TEST_RESULTS.md`](docs/TEST_RESULTS.md) for the exact validation performed in the initial source drop and what still requires an Android build environment.
