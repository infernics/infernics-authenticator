package infernics.authenticator.crypto

import org.bouncycastle.crypto.PasswordConverter
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

/** Argon2id v=19, UTF-8 password conversion, 32-byte output. */
object Argon2idKdf {
    const val SALT_LENGTH_BYTES = 16
    const val KEY_LENGTH_BYTES = 32

    fun deriveKey(
        password: CharArray,
        salt: ByteArray,
        parameters: KdfParameters = KdfParameters()
    ): ByteArray {
        require(password.isNotEmpty()) { "Password must not be empty" }
        require(salt.size == SALT_LENGTH_BYTES) { "Argon2id salt must be 16 bytes" }
        parameters.validate()

        val passwordCopy = password.copyOf()
        val saltCopy = salt.copyOf()
        val output = ByteArray(KEY_LENGTH_BYTES)
        val builder = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(parameters.iterations)
            .withMemoryAsKB(parameters.memoryKiB)
            .withParallelism(parameters.parallelism)
            .withSalt(saltCopy)
            .withCharToByteConverter(PasswordConverter.UTF8)

        try {
            val generator = Argon2BytesGenerator()
            generator.init(builder.build())
            generator.generateBytes(passwordCopy, output)
            return output
        } catch (failure: Throwable) {
            output.fill(0)
            throw failure
        } finally {
            passwordCopy.fill('\u0000')
            saltCopy.fill(0)
            builder.clear()
        }
    }
}
