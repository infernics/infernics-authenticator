package infernics.authenticator.crypto

/** Immutable, defensive-copy container for the encrypted vault representation. */
class VaultEnvelope internal constructor(
    val formatVersion: Int,
    val kdfParameters: KdfParameters,
    salt: ByteArray,
    wrappingNonce: ByteArray,
    wrappedVaultKey: ByteArray,
    payloadNonce: ByteArray,
    encryptedPayload: ByteArray
) {
    private val saltValue = salt.copyOf()
    private val wrappingNonceValue = wrappingNonce.copyOf()
    private val wrappedVaultKeyValue = wrappedVaultKey.copyOf()
    private val payloadNonceValue = payloadNonce.copyOf()
    private val encryptedPayloadValue = encryptedPayload.copyOf()

    val salt: ByteArray get() = saltValue.copyOf()
    val wrappingNonce: ByteArray get() = wrappingNonceValue.copyOf()
    val wrappedVaultKey: ByteArray get() = wrappedVaultKeyValue.copyOf()
    val payloadNonce: ByteArray get() = payloadNonceValue.copyOf()
    val encryptedPayload: ByteArray get() = encryptedPayloadValue.copyOf()

    internal fun saltUnsafe() = saltValue
    internal fun wrappingNonceUnsafe() = wrappingNonceValue
    internal fun wrappedVaultKeyUnsafe() = wrappedVaultKeyValue
    internal fun payloadNonceUnsafe() = payloadNonceValue
    internal fun encryptedPayloadUnsafe() = encryptedPayloadValue

    internal fun withPayload(nonce: ByteArray, ciphertext: ByteArray) = VaultEnvelope(
        formatVersion, kdfParameters, saltValue, wrappingNonceValue,
        wrappedVaultKeyValue, nonce, ciphertext
    )

    internal fun withNewPasswordMaterial(
        newKdf: KdfParameters,
        newSalt: ByteArray,
        newWrappingNonce: ByteArray,
        newWrappedKey: ByteArray
    ) = VaultEnvelope(
        formatVersion, newKdf, newSalt, newWrappingNonce,
        newWrappedKey, payloadNonceValue, encryptedPayloadValue
    )

    init {
        require(formatVersion == CURRENT_FORMAT_VERSION) { "Unsupported vault format version" }
        kdfParameters.validate()
        require(saltValue.size == Argon2idKdf.SALT_LENGTH_BYTES)
        require(wrappingNonceValue.size == AesGcm.NONCE_LENGTH_BYTES)
        require(wrappedVaultKeyValue.size == AesGcm.KEY_LENGTH_BYTES + AesGcm.TAG_LENGTH_BITS / 8)
        require(payloadNonceValue.size == AesGcm.NONCE_LENGTH_BYTES)
        require(encryptedPayloadValue.size in (AesGcm.TAG_LENGTH_BITS / 8)..MAX_ENCRYPTED_PAYLOAD_BYTES)
    }

    companion object {
        const val CURRENT_FORMAT_VERSION = 1
        const val MAX_ENCRYPTED_PAYLOAD_BYTES = 8 * 1024 * 1024
    }
}
