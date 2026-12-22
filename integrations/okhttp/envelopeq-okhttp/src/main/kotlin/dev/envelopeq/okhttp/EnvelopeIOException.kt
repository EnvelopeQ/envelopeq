package dev.envelopeq.okhttp

import java.io.IOException

/**
 * A failure with an EnvelopeQ error code (spec 2.7), for example `E301`.
 *
 * OkHttp hands only an [IOException] from an interceptor to `Callback.onFailure`, so the
 * integration reports spec errors as this type. The message is a fixed description and never
 * carries a key, a body or an envelope.
 *
 * @property serverCode with E313, the code in the server's unencrypted error response, if it has
 * one (2.6.2 rule 1). It is not authenticated: anyone on the path can produce it.
 * @property authenticated true if the server sent [code] in an encrypted error response (3.8).
 */
internal class EnvelopeIOException(
    val code: String,
    message: String,
    val serverCode: String? = null,
    val authenticated: Boolean = false,
) : IOException("$code: $message")
