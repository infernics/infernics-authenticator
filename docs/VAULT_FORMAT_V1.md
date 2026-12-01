# `.infauth` vault envelope, version 1

All integer values are unsigned in meaning and encoded as 32-bit big-endian integers. The current Kotlin codec reads them as signed integers and rejects unsupported/out-of-range values.

| Field | Size | Description |
|---|---:|---|
| Magic | 8 bytes | ASCII `INFRAUTH` |
| Format version | 4 bytes | `1` |
| Argon2 memory cost | 4 bytes | KiB; 32768–131072 |
| Argon2 iterations | 4 bytes | 1–10 |
| Argon2 parallelism | 4 bytes | 1–4 |
| Salt | 16 bytes | Random KDF salt |
| Wrapping nonce | 12 bytes | Random AES-GCM nonce |
| Wrapped DEK | 48 bytes | 32-byte DEK + 16-byte GCM tag |
| Payload nonce | 12 bytes | Random AES-GCM nonce |
| Ciphertext length | 4 bytes | Bytes, including GCM tag |
| Encrypted payload | variable | AES-256-GCM ciphertext + tag |

Wrapping AAD is the domain separator `InfernicsAuthenticator/VaultKey/v1`, format version, KDF parameters, and salt. Payload AAD is `InfernicsAuthenticator/VaultPayload/v1` plus format version.

The payload is a serialized account collection. It must not be written to disk in plaintext. Storage code must use atomic replacement and must never mutate the only valid copy in place.

This format is an initial implementation contract, not yet a production-stability guarantee. Any incompatible change must increment the format version and include a migration path and test fixtures.
