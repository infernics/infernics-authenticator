package infernics.authenticator.crypto

import java.io.Closeable

/** Result of a successful unlock. Call close() when the application locks the vault. */
class UnlockedVault internal constructor(
    val session: VaultSession,
    initialPayload: ByteArray
) : Closeable {
    private var payload: ByteArray? = initialPayload

    /** Transfers ownership of the decrypted payload to the caller. */
    fun takeInitialPayload(): ByteArray {
        val value = checkNotNull(payload) { "Initial payload has already been taken" }
        payload = null
        return value
    }

    override fun close() {
        payload?.fill(0)
        payload = null
        session.close()
    }
}
