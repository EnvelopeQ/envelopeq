package dev.envelopeq.okhttp

/**
 * What the client keeps per service after a manifest passed verification (spec 2.3.3, after
 * step 9): the manifest's `serial`, its `issued_at` and its payload. It is kept across restarts
 * by a [ManifestStore] so that an older manifest cannot be replayed.
 *
 * @property serial the manifest serial, an unsigned 64-bit value stored in a [Long].
 * @property issuedAt the manifest's `issued_at`, Unix seconds.
 */
public class ManifestState(
    public val serial: Long,
    public val issuedAt: Long,
    payload: ByteArray,
) {
    private val payloadBytes: ByteArray = payload.copyOf()

    /** The signed manifest payload (2.3.1), as a copy. */
    public val payload: ByteArray get() = payloadBytes.copyOf()
}

/** A manifest that passed verification, with the times the cache needs to refresh it. */
internal class VerifiedManifest(
    val state: ManifestState,
    val issuedAt: Long,
    val expiresAt: Long,
)

/**
 * Manifest verification (2.3.3). Replaced by the binding call in the follow-up of #25; it
 * mirrors the core's `verify_manifest` and `ManifestState::is_signer_configured`.
 */
internal interface ManifestVerifier {
    /** Steps 1 to 9 of 2.3.3; throws [EnvelopeIOException] with the code of the failing step. */
    fun verify(
        body: ByteArray,
        now: Long,
        stored: ManifestState?,
    ): VerifiedManifest

    /** False when the signer of [stored] is no longer configured (2.3.3: delete the state). */
    fun isSignerConfigured(stored: ManifestState): Boolean

    /** Steps 6 and 7 of 2.3.3 again, before every seal (2.3.4); throws on failure. */
    fun recheck(
        manifest: VerifiedManifest,
        now: Long,
    )
}

/** Where the manifest bytes come from; [ManifestFetcher] in production. */
internal fun interface ManifestSource {
    /** The manifest body, at most [MAX_MANIFEST] bytes. */
    fun fetch(): ByteArray
}

/** The current time in Unix seconds (3.6.1). */
internal fun interface Clock {
    fun now(): Long

    companion object {
        /** The system clock. */
        val SYSTEM: Clock = Clock { System.currentTimeMillis() / MILLIS_PER_SECOND }
        private const val MILLIS_PER_SECOND = 1_000L
    }
}
