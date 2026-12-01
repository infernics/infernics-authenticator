package infernics.authenticator.crypto

import java.nio.charset.StandardCharsets

/** Password-wrapped random data-encryption key (DEK) vault construction. */
object VaultCrypto {
    private val wrapDomain = "InfernicsAuthenticator/VaultKey/v1".toByteArray(StandardCharsets.US_ASCII)
    private val payloadDomain = "InfernicsAuthenticator/VaultPayload/v1".toByteArray(StandardCharsets.US_ASCII)

    fun create(
        password: CharArray,
        initialPayload: ByteArray,
        kdfParameters: KdfParameters = KdfParameters()
    ): VaultEnvelope {
        require(password.isNotEmpty()) { "Password must not be empty" }
        require(initialPayload.size <= VaultEnvelope.MAX_ENCRYPTED_PAYLOAD_BYTES - AesGcm.TAG_LENGTH_BITS / 8) {
            "Vault payload is too large"
        }
        kdfParameters.validate()

        val salt = AesGcm.randomBytes(Argon2idKdf.SALT_LENGTH_BYTES)
        val wrappingNonce = AesGcm.randomBytes(AesGcm.NONCE_LENGTH_BYTES)
        val payloadNonce = AesGcm.randomBytes(AesGcm.NONCE_LENGTH_BYTES)
        val vaultKey = AesGcm.randomBytes(AesGcm.KEY_LENGTH_BYTES)
        var derivedKey: ByteArray? = null
        try {
            val generatedKey = Argon2idKdf.deriveKey(password, salt, kdfParameters)
            derivedKey = generatedKey
            val wrapAad = wrapAad(VaultEnvelope.CURRENT_FORMAT_VERSION, kdfParameters, salt)
            val wrappedKey = AesGcm.encrypt(generatedKey, wrappingNonce, vaultKey, wrapAad)
            val encryptedPayload = AesGcm.encrypt(
                vaultKey,
                payloadNonce,
                initialPayload,
                payloadAad(VaultEnvelope.CURRENT_FORMAT_VERSION)
            )
            return VaultEnvelope(
                VaultEnvelope.CURRENT_FORMAT_VERSION,
                kdfParameters,
                salt,
                wrappingNonce,
                wrappedKey,
                payloadNonce,
                encryptedPayload
            )
        } finally {
            derivedKey?.fill(0)
            vaultKey.fill(0)
            salt.fill(0)
        }
    }

    fun unlock(envelope: VaultEnvelope, password: CharArray): UnlockedVault {
        require(password.isNotEmpty()) { "Password must not be empty" }
        val derivedKey = Argon2idKdf.deriveKey(password, envelope.saltUnsafe(), envelope.kdfParameters)
        val vaultKey = try {
            AesGcm.decrypt(
                derivedKey,
                envelope.wrappingNonceUnsafe(),
                envelope.wrappedVaultKeyUnsafe(),
                wrapAad(envelope.formatVersion, envelope.kdfParameters, envelope.saltUnsafe())
            )
        } finally {
            derivedKey.fill(0)
        }
        try {
            val session = VaultSession(vaultKey)
            try {
                val payload = session.decryptPayload(envelope)
                return UnlockedVault(session, payload)
            } catch (failure: Throwable) {
                session.close()
                throw failure
            }
        } finally {
            vaultKey.fill(0)
        }
    }

    /** Re-wraps the same random DEK under a new password; payload ciphertext is unchanged. */
    fun changePassword(
        envelope: VaultEnvelope,
        currentPassword: CharArray,
        newPassword: CharArray,
        newKdfParameters: KdfParameters = envelope.kdfParameters
    ): VaultEnvelope {
        require(newPassword.isNotEmpty()) { "New password must not be empty" }
        newKdfParameters.validate()
        val oldDerivedKey = Argon2idKdf.deriveKey(
            currentPassword,
            envelope.saltUnsafe(),
            envelope.kdfParameters
        )
        val vaultKey = try {
            AesGcm.decrypt(
                oldDerivedKey,
                envelope.wrappingNonceUnsafe(),
                envelope.wrappedVaultKeyUnsafe(),
                wrapAad(envelope.formatVersion, envelope.kdfParameters, envelope.saltUnsafe())
            )
        } finally {
            oldDerivedKey.fill(0)
        }

        val newSalt = AesGcm.randomBytes(Argon2idKdf.SALT_LENGTH_BYTES)
        val newNonce = AesGcm.randomBytes(AesGcm.NONCE_LENGTH_BYTES)
        var newDerivedKey: ByteArray? = null
        try {
            val generatedKey = Argon2idKdf.deriveKey(newPassword, newSalt, newKdfParameters)
            newDerivedKey = generatedKey
            val newWrappedKey = AesGcm.encrypt(
                generatedKey,
                newNonce,
                vaultKey,
                wrapAad(envelope.formatVersion, newKdfParameters, newSalt)
            )
            return envelope.withNewPasswordMaterial(newKdfParameters, newSalt, newNonce, newWrappedKey)
        } finally {
            vaultKey.fill(0)
            newSalt.fill(0)
            newDerivedKey?.fill(0)
        }
    }

    internal fun payloadAad(version: Int): ByteArray = payloadDomain + byteArrayOf(version.toByte())

    private fun wrapAad(version: Int, parameters: KdfParameters, salt: ByteArray): ByteArray =
        wrapDomain + byteArrayOf(version.toByte()) +
            intBytes(parameters.memoryKiB) + intBytes(parameters.iterations) +
            intBytes(parameters.parallelism) + salt

    private fun intBytes(value: Int): ByteArray = byteArrayOf(
        (value ushr 24).toByte(), (value ushr 16).toByte(),
        (value ushr 8).toByte(), value.toByte()
    )
}
