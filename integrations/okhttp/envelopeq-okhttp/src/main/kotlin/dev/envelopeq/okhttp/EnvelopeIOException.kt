package dev.envelopeq.okhttp

import java.io.IOException

/**
 * A failure with an EnvelopeQ error code (spec 2.7), for example `E301`.
 *
 * OkHttp hands only an [IOException] from an interceptor to `Callback.onFailure`, so the
 * integration reports spec errors as this type. The message is a fixed description and never
 * carries a key, a body or an envelope.
 */
internal class EnvelopeIOException(
    val code: String,
    message: String,
) : IOException("$code: $message")
