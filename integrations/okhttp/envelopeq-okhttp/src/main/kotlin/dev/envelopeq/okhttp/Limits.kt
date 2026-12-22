package dev.envelopeq.okhttp

import okio.Buffer
import okio.BufferedSource

/** Largest manifest the client accepts, in bytes (spec 2.1, `MAX_MANIFEST`). */
internal const val MAX_MANIFEST: Int = 65_536

/**
 * Largest request envelope that any policy allows, in bytes (1.3.5 step 2). The codec checks the
 * effective `max_envelope_size` of the manifest (2.4.2).
 */
internal const val MAX_ENVELOPE: Long = 1_048_576

/** Default largest response body the client reads, in bytes (1.4.4 step 3). */
internal const val DEFAULT_MAX_RESPONSE_SIZE: Long = 16_777_216

/** Largest value of the response limit: the body is opened in one byte array. */
internal const val LARGEST_MAX_RESPONSE_SIZE: Long = Int.MAX_VALUE - 8L

/**
 * Most bytes read from an unencrypted error response (2.6.2 rule 1): one more than the largest
 * valid one, so that a larger one is seen.
 */
internal const val MAX_PROBLEM_READ: Long = 1_025

/**
 * Least time between two manifest fetches that are not needed to seal at all: after server
 * code E310 (2.6.2 rule 3) and for a refresh before expiry (2.3.4). Counted from the last
 * fetch attempt.
 */
internal const val REFETCH_INTERVAL_SECONDS: Long = 60

/** Longest time one manifest fetch may take, from connect to the last body byte. */
internal const val MAX_FETCH_MILLIS: Long = 30_000

/** Bounds of the refresh margin, in seconds (see [refreshMargin]). */
internal const val MIN_REFRESH_MARGIN_SECONDS: Long = 60
internal const val MAX_REFRESH_MARGIN_SECONDS: Long = 3_600

private const val REFRESH_MARGIN_DIVISOR: Long = 10

/**
 * How long before `expiresAt` the cache fetches a new manifest (2.3.4, "SHOULD fetch a new
 * manifest before the cached one expires"): 10% of the lifetime, at least 60 s, at most 1 h.
 */
internal fun refreshMargin(
    issuedAt: Long,
    expiresAt: Long,
): Long =
    ((expiresAt - issuedAt) / REFRESH_MARGIN_DIVISOR)
        .coerceIn(MIN_REFRESH_MARGIN_SECONDS, MAX_REFRESH_MARGIN_SECONDS)

/** Takes at most [limit] bytes from this source, fewer if it ends before. */
internal fun BufferedSource.readUpTo(limit: Long): Buffer {
    val buffer = Buffer()
    while (buffer.size < limit) {
        if (read(buffer, limit - buffer.size) == -1L) break
    }
    return buffer
}
