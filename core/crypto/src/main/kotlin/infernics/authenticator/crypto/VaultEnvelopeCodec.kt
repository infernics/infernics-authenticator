package infernics.authenticator.crypto

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException

/** Strict, bounded binary codec for .infauth vault containers. */
object VaultEnvelopeCodec {
    private val MAGIC = "INFRAUTH".toByteArray(Charsets.US_ASCII)
    const val MAX_FILE_BYTES = VaultEnvelope.MAX_ENCRYPTED_PAYLOAD_BYTES + 256

    fun encode(envelope: VaultEnvelope): ByteArray {
        val output = ByteArrayOutputStream()
        DataOutputStream(output).use { data ->
            data.write(MAGIC)
            data.writeInt(envelope.formatVersion)
            data.writeInt(envelope.kdfParameters.memoryKiB)
            data.writeInt(envelope.kdfParameters.iterations)
            data.writeInt(envelope.kdfParameters.parallelism)
            data.write(envelope.saltUnsafe())
            data.write(envelope.wrappingNonceUnsafe())
            data.write(envelope.wrappedVaultKeyUnsafe())
            data.write(envelope.payloadNonceUnsafe())
            val ciphertext = envelope.encryptedPayloadUnsafe()
            data.writeInt(ciphertext.size)
            data.write(ciphertext)
        }
        return output.toByteArray().also {
            require(it.size <= MAX_FILE_BYTES) { "Vault file exceeds maximum size" }
        }
    }

    fun decode(encoded: ByteArray): VaultEnvelope {
        require(encoded.size in MIN_FILE_BYTES..MAX_FILE_BYTES) { "Invalid vault file size" }
        try {
            DataInputStream(ByteArrayInputStream(encoded)).use { data ->
                val magic = ByteArray(MAGIC.size)
                data.readFully(magic)
                require(magic.contentEquals(MAGIC)) { "Not an Infernics Authenticator vault" }

                val version = data.readInt()
                require(version == VaultEnvelope.CURRENT_FORMAT_VERSION) { "Unsupported vault format version" }
                val kdf = KdfParameters(
                    memoryKiB = data.readInt(),
                    iterations = data.readInt(),
                    parallelism = data.readInt()
                )
                kdf.validate()

                val salt = ByteArray(Argon2idKdf.SALT_LENGTH_BYTES).also(data::readFully)
                val wrappingNonce = ByteArray(AesGcm.NONCE_LENGTH_BYTES).also(data::readFully)
                val wrappedKey = ByteArray(AesGcm.KEY_LENGTH_BYTES + AesGcm.TAG_LENGTH_BITS / 8).also(data::readFully)
                val payloadNonce = ByteArray(AesGcm.NONCE_LENGTH_BYTES).also(data::readFully)
                val ciphertextLength = data.readInt()
                require(ciphertextLength in (AesGcm.TAG_LENGTH_BITS / 8)..VaultEnvelope.MAX_ENCRYPTED_PAYLOAD_BYTES) {
                    "Invalid encrypted payload length"
                }
                require(ciphertextLength == data.available()) { "Unexpected trailing or missing vault data" }
                val ciphertext = ByteArray(ciphertextLength).also(data::readFully)
                require(data.available() == 0) { "Unexpected trailing vault data" }

                return VaultEnvelope(version, kdf, salt, wrappingNonce, wrappedKey, payloadNonce, ciphertext)
            }
        } catch (failure: EOFException) {
            throw IllegalArgumentException("Truncated vault file", failure)
        } catch (failure: IOException) {
            throw IllegalArgumentException("Unable to read vault file", failure)
        }
    }

    private const val MIN_FILE_BYTES = 8 + 4 * 4 + 16 + 12 + 48 + 12 + 4 + 16
}
