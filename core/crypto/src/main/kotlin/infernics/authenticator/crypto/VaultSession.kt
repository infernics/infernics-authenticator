package infernics.authenticator.crypto

import java.io.Closeable

/** Holds the unwrapped random vault key only for the lifetime of an unlocked session. */
class VaultSession internal constructor(vaultKey: ByteArray) : Closeable {
    private val key = vaultKey.copyOf()
    @Volatile private var closed = false

    @Synchronized
    fun decryptPayload(envelope: VaultEnvelope): ByteArray {
        checkOpen()
        check(envelope.formatVersion == VaultEnvelope.CURRENT_FORMAT_VERSION)
        return AesGcm.decrypt(
            key,
            envelope.payloadNonceUnsafe(),
            envelope.encryptedPayloadUnsafe(),
            VaultCrypto.payloadAad(envelope.formatVersion)
        )
    }

    @Synchronized
    fun encryptPayload(envelope: VaultEnvelope, cleartext: ByteArray): VaultEnvelope {
        checkOpen()
        require(cleartext.size <= VaultEnvelope.MAX_ENCRYPTED_PAYLOAD_BYTES - AesGcm.TAG_LENGTH_BITS / 8) {
            "Vault payload is too large"
        }
        val nonce = AesGcm.randomBytes(AesGcm.NONCE_LENGTH_BYTES)
        val ciphertext = AesGcm.encrypt(
            key,
            nonce,
            cleartext,
            VaultCrypto.payloadAad(envelope.formatVersion)
        )
        return envelope.withPayload(nonce, ciphertext)
    }

    @Synchronized
    override fun close() {
        if (!closed) {
            key.fill(0)
            closed = true
        }
    }

    private fun checkOpen() = check(!closed) { "Vault session is closed" }
}
