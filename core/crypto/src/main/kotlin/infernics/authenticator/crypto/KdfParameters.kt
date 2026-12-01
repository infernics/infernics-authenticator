package infernics.authenticator.crypto

/** Persisted Argon2id parameters. Values are validated before any memory allocation. */
data class KdfParameters(
    val memoryKiB: Int = DEFAULT_MEMORY_KIB,
    val iterations: Int = DEFAULT_ITERATIONS,
    val parallelism: Int = DEFAULT_PARALLELISM
) {
    fun validate() {
        require(memoryKiB in MIN_MEMORY_KIB..MAX_MEMORY_KIB) { "Unsupported Argon2id memory cost" }
        require(iterations in MIN_ITERATIONS..MAX_ITERATIONS) { "Unsupported Argon2id iteration count" }
        require(parallelism in MIN_PARALLELISM..MAX_PARALLELISM) { "Unsupported Argon2id parallelism" }
        require(memoryKiB >= 8 * parallelism) { "Argon2id memory cost is too small for parallelism" }
    }

    companion object {
        const val DEFAULT_MEMORY_KIB = 64 * 1024
        const val DEFAULT_ITERATIONS = 3
        const val DEFAULT_PARALLELISM = 1

        // The upper bounds are intentionally finite: KDF metadata is untrusted input.
        const val MIN_MEMORY_KIB = 32 * 1024
        const val MAX_MEMORY_KIB = 128 * 1024
        const val MIN_ITERATIONS = 1
        const val MAX_ITERATIONS = 10
        const val MIN_PARALLELISM = 1
        const val MAX_PARALLELISM = 4
    }
}
