package infernics.authenticator.crypto

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import kotlin.test.Test
import kotlin.test.assertEquals

class Argon2idRfcTest {
    @Test
    fun bouncyCastleMatchesRfc9106Argon2idVector() {
        // RFC 9106 section 5.3. Tiny 32 KiB vector is for algorithm conformance only,
        // not an acceptable production password-KDF setting.
        val password = ByteArray(32) { 0x01 }
        val salt = ByteArray(16) { 0x02 }
        val secret = ByteArray(8) { 0x03 }
        val additional = ByteArray(12) { 0x04 }
        val parameters = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(3)
            .withMemoryAsKB(32)
            .withParallelism(4)
            .withSalt(salt)
            .withSecret(secret)
            .withAdditional(additional)
            .build()
        val output = ByteArray(32)
        try {
            Argon2BytesGenerator().apply { init(parameters) }.generateBytes(password, output)
            val expected = "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
            assertEquals(expected, output.joinToString("") { "%02x".format(it.toInt() and 0xFF) })
        } finally {
            password.fill(0)
            salt.fill(0)
            secret.fill(0)
            additional.fill(0)
            output.fill(0)
            parameters.clear()
        }
    }
}
