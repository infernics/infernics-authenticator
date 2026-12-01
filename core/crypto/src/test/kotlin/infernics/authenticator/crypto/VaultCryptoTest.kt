package infernics.authenticator.crypto

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals

class VaultCryptoTest {
    private val testKdf = KdfParameters(memoryKiB = 32 * 1024, iterations = 1, parallelism = 1)

    @Test
    fun createsUnlocksAndRoundTripsEnvelope() {
        val password = "correct horse battery staple".toCharArray()
        val payload = "encrypted otp records".toByteArray()
        val envelope = VaultCrypto.create(password, payload, testKdf)
        val serialized = VaultEnvelopeCodec.encode(envelope)
        val decoded = VaultEnvelopeCodec.decode(serialized)

        VaultCrypto.unlock(decoded, password).use { unlocked ->
            assertContentEquals(payload, unlocked.takeInitialPayload())
        }
    }

    @Test
    fun emptyPayloadCanBeEncodedAndDecoded() {
        val password = "empty payload".toCharArray()
        val envelope = VaultCrypto.create(password, byteArrayOf(), testKdf)
        val decoded = VaultEnvelopeCodec.decode(VaultEnvelopeCodec.encode(envelope))
        VaultCrypto.unlock(decoded, password).use { unlocked ->
            assertContentEquals(byteArrayOf(), unlocked.takeInitialPayload())
        }
    }

    @Test
    fun wrongPasswordCannotUnlockVault() {
        val envelope = VaultCrypto.create("first password".toCharArray(), byteArrayOf(1, 2, 3), testKdf)
        assertFailsWith<Exception> {
            VaultCrypto.unlock(envelope, "wrong password".toCharArray())
        }
    }

    @Test
    fun sessionCanUpdateEncryptedPayload() {
        val password = "local passphrase".toCharArray()
        val envelope = VaultCrypto.create(password, "before".toByteArray(), testKdf)
        VaultCrypto.unlock(envelope, password).use { unlocked ->
            unlocked.takeInitialPayload().fill(0)
            val updated = unlocked.session.encryptPayload(envelope, "after".toByteArray())
            assertContentEquals("after".toByteArray(), unlocked.session.decryptPayload(updated))
        }
    }

    @Test
    fun passwordCanBeChangedWithoutReencryptingPayload() {
        val oldPassword = "old password".toCharArray()
        val newPassword = "new password".toCharArray()
        val envelope = VaultCrypto.create(oldPassword, "preserve me".toByteArray(), testKdf)
        val changed = VaultCrypto.changePassword(envelope, oldPassword, newPassword, testKdf)

        assertFailsWith<Exception> { VaultCrypto.unlock(changed, oldPassword) }
        VaultCrypto.unlock(changed, newPassword).use { unlocked ->
            assertContentEquals("preserve me".toByteArray(), unlocked.takeInitialPayload())
        }
        assertNotEquals(envelope.salt.toList(), changed.salt.toList())
        assertContentEquals(envelope.encryptedPayload, changed.encryptedPayload)
    }

    @Test
    fun alteredCiphertextAndInvalidKdfParametersAreRejected() {
        val password = "tamper test".toCharArray()
        val envelope = VaultCrypto.create(password, "protected".toByteArray(), testKdf)
        val bytes = VaultEnvelopeCodec.encode(envelope)
        bytes[bytes.lastIndex] = (bytes.last().toInt() xor 0x01).toByte()
        val tampered = VaultEnvelopeCodec.decode(bytes)
        assertFailsWith<Exception> { VaultCrypto.unlock(tampered, password) }
        assertFailsWith<IllegalArgumentException> {
            KdfParameters(memoryKiB = Int.MAX_VALUE, iterations = 1, parallelism = 1).validate()
        }
    }

    @Test
    fun codecRejectsTruncationAndTrailingData() {
        val envelope = VaultCrypto.create("codec password".toCharArray(), byteArrayOf(4, 5), testKdf)
        val encoded = VaultEnvelopeCodec.encode(envelope)
        assertFailsWith<IllegalArgumentException> { VaultEnvelopeCodec.decode(encoded.copyOf(encoded.size - 1)) }
        assertFailsWith<IllegalArgumentException> { VaultEnvelopeCodec.decode(encoded + byteArrayOf(0)) }
    }
}
