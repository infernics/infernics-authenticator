# Initial threat model

## Assets

- OTP shared secrets (TOTP/HOTP seeds)
- HOTP counters
- Vault master passphrase-derived wrapping key
- Random vault data-encryption key
- Encrypted backup files and backup passphrases

## Primary threats

1. Offline attacker obtains an app-private vault file or a copied backup.
2. Attacker tampers with vault metadata, nonce, ciphertext, or KDF parameters.
3. Malformed import or backup input attempts to cause excessive memory use, parser confusion, or partial writes.
4. App is backgrounded or the screen is captured while codes are visible.
5. Accidental logging, crash dumps, clipboard persistence, or Android backup exposes secrets.
6. Interrupted persistence leaves a partially written vault or an HOTP counter rollback.

## Initial mitigations

- Argon2id with bounded, versioned parameters and random salt.
- Random DEK wrapped with AES-256-GCM; payload encrypted with a separate nonce.
- Authenticated metadata and ciphertext; strict envelope size/length parsing.
- No network permission in the initial manifest.
- Android backup disabled.
- `FLAG_SECURE` enabled in the initial activity shell.
- Explicit session close and best-effort zeroization of the in-memory DEK.
- RFC test vectors for OTP algorithms and Argon2id library conformance.

## Out of scope / not guaranteed

- A rooted or fully compromised operating system.
- Malware with accessibility, screen-capture, process-memory, or privileged access.
- Hardware/firmware compromise, keylogger, or malicious keyboard.
- Absolute zeroization of all JVM/ART copies; managed runtimes do not guarantee this.
- Recovery of a forgotten master password without a separately designed recovery mechanism.

## Required before production

- Android Keystore design for local unlock/biometric gating without making device-bound keys the only portable recovery path.
- Atomic file replacement and crash-consistent HOTP counter commits.
- Clipboard lifetime management and privacy-safe app-switcher preview.
- Import parser fuzzing and strict format-specific validation.
- Backup format review, including anti-rollback UX for HOTP.
- Dependency/license review and reproducible release signing.
- Independent security review and on-device performance measurements.
