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
 * Manifest verification (2.3.3). Replaced by the binding call in the follow-up of #25; it will
 * mirror the core's `verify_manifest` and `ManifestState::is_signer_configured`, which come with
 * #15.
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

/**
 * A sealed request: the envelope, and the context that opens its response. The context holds
 * secrets; closing it destroys them (1.7 rule 1) and must not throw.
 */
internal class Sealed(
    val envelope: ByteArray,
    val context: AutoCloseable,
)

/**
 * What the core needs from the head of a response. A header that is repeated is given as one
 * value joined with ", " (RFC 9110, 5.3), so no value is hidden from the checks.
 */
internal class ResponseHead(
    val status: Int,
    val contentType: String?,
    val contentEncoding: String?,
    val envelopeqContentType: String?,
)

/** What a response is by its headers alone (1.4.4 steps 1 and 2). */
internal enum class ResponseKind {
    /** `application/envelopeq-response` without a content coding. */
    ENVELOPE,

    /** `application/problem+json`: an unencrypted error response (2.6). */
    PROBLEM,
}

/**
 * Seal and open of one service. Replaced by the binding call in the follow-up of #25. Every
 * failure with a spec code is an [EnvelopeIOException]. No exception text carries a key, a body
 * or an envelope (1.7 rule 2). The caller owns the arrays it passes and gets, and overwrites the
 * plaintext ones after the call.
 */
internal interface EnvelopeCodec {
    /**
     * Seals a request (1.3.4). [target] is the request target as sent, [contentType] the value
     * of `EnvelopeQ-Content-Type` or null if the header is absent.
     */
    fun seal(
        manifest: VerifiedManifest,
        method: String,
        target: String,
        contentType: String?,
        body: ByteArray,
    ): Sealed

    /** Steps 1 and 2 of 1.4.4; throws E108 or E110. */
    fun checkHeaders(head: ResponseHead): ResponseKind

    /**
     * Opens a response (1.4.4) with the [context] of its request and returns the plaintext. An
     * unencrypted error response always fails with E313, with the server code if 2.6.2 allows
     * one; its [body] has at most [MAX_PROBLEM_READ] bytes.
     */
    fun open(
        context: AutoCloseable,
        head: ResponseHead,
        body: ByteArray,
    ): ByteArray
}
