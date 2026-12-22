package dev.envelopeq.okhttp

import okhttp3.HttpUrl
import okhttp3.Interceptor
import okhttp3.MediaType
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import okio.BufferedSink
import java.io.IOException

private const val SEAL_FAILED = "sealing the request failed"
private const val CONTENT_TYPE = "Content-Type"
private const val CONTENT_ENCODING = "Content-Encoding"
private const val ENVELOPEQ_CONTENT_TYPE = "EnvelopeQ-Content-Type"
private const val ENCRYPTED_PROBLEM_TYPE = "application/envelopeq-problem+json"
private val REQUEST_TYPE = "application/envelopeq-request".toMediaType()

/**
 * Seals every request (1.3) and opens its response (1.4.4).
 *
 * Failing closed (2.3.4): if there is no usable manifest or sealing fails, the call fails and
 * nothing is sent. That includes a request without a body, for which format version 1 has no
 * envelope (1.6). Use [EnvelopeOkHttp.configure] to add it to a client, not the constructor alone.
 */
internal class EnvelopeInterceptor(
    private val manifests: ManifestCache,
    private val codec: EnvelopeCodec,
    private val maxResponseSize: Long,
) : Interceptor {
    init {
        require(maxResponseSize in 1..LARGEST_MAX_RESPONSE_SIZE) {
            "maxResponseSize must be 1 to $LARGEST_MAX_RESPONSE_SIZE bytes"
        }
    }

    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        // As OkHttp does: the type of the body wins over a Content-Type header, and the value is
        // trimmed when it is set. The value that is bound must be the one that is sent (1.3.3).
        val contentType = (request.body?.contentType()?.toString() ?: request.header(CONTENT_TYPE))?.trim()
        val sealed = asIOException(SEAL_FAILED) { seal(request, contentType) }
        return sealed.context.use { context ->
            val sealedRequest = asIOException(SEAL_FAILED) { envelopeRequest(request, contentType, sealed) }
            chain.proceed(sealedRequest).use { response ->
                asIOException("opening the response failed") { open(request, context, response) }
            }
        }
    }

    private fun seal(
        request: Request,
        contentType: String?,
    ): Sealed {
        val body = sealableBody(request)
        // A fetch can take long. Done first, no plaintext copy waits in memory for it; the call
        // below, right before the seal, is the recheck of 2.3.4.
        manifests.current()
        val plaintext = body.readPlaintext()
        try {
            return codec.seal(manifests.current(), request.method, target(request.url), contentType, plaintext)
        } finally {
            plaintext.fill(0)
        }
    }

    private fun envelopeRequest(
        request: Request,
        contentType: String?,
        sealed: Sealed,
    ): Request {
        val body = EnvelopeBody(sealed.envelope)
        val builder =
            request
                .newBuilder()
                .method(request.method, body)
                .header(CONTENT_TYPE, REQUEST_TYPE.toString())
                .header("Accept-Encoding", "identity")
                .removeHeader(ENVELOPEQ_CONTENT_TYPE)
                .tag(SendOnce::class.java, SendOnce(body))
        if (contentType != null) builder.header(ENVELOPEQ_CONTENT_TYPE, contentType)
        return builder.build()
    }

    /** 1.4.4, in its order; stops at the first failure. */
    private fun open(
        request: Request,
        context: AutoCloseable,
        response: Response,
    ): Response {
        val head =
            ResponseHead(
                response.code,
                response.joined(CONTENT_TYPE),
                response.joined(CONTENT_ENCODING),
                response.joined(ENVELOPEQ_CONTENT_TYPE),
                response.sentRequestAtMillis,
                response.receivedResponseAtMillis,
            )
        val plaintext =
            when (codec.checkHeaders(head)) {
                ResponseKind.PROBLEM -> failWithProblem(context, head, response)
                ResponseKind.ENVELOPE -> codec.open(context, head, readEnvelope(response))
            }
        try {
            // The codec must have failed (3.8); the app must not take it for an answer.
            check(head.envelopeqContentType != ENCRYPTED_PROBLEM_TYPE) { "an encrypted error response was returned" }
            return openedResponse(request, response, head.envelopeqContentType, plaintext)
        } finally {
            // The response body has its own copy, which belongs to the app (1.7 rule 1).
            plaintext.fill(0)
        }
    }

    private fun openedResponse(
        request: Request,
        response: Response,
        contentType: String?,
        plaintext: ByteArray,
    ): Response {
        val headers =
            response.headers
                .newBuilder()
                .removeAll(CONTENT_TYPE)
                .removeAll("Content-Length")
                .removeAll("Transfer-Encoding")
                .add("Content-Length", plaintext.size.toString())
        // The checked `add` rejects a non-ASCII value with a RuntimeException.
        contentType?.let { headers.addUnsafeNonAscii(CONTENT_TYPE, it) }
        return response
            .newBuilder()
            .request(request)
            .headers(headers.build())
            .body(plaintext.toResponseBody(contentType?.toMediaTypeOrNull()))
            .build()
    }

    /** An unencrypted error response never succeeds (2.6.2), whatever the codec returns. */
    private fun failWithProblem(
        context: AutoCloseable,
        head: ResponseHead,
        response: Response,
    ): Nothing {
        val body = readProblem(response)
        try {
            codec.open(context, head, body)
        } catch (e: EnvelopeIOException) {
            // For later requests only; this one is not sent again (2.6.2 rules 2 and 3).
            if (e.code == "E313" && e.serverCode == "E310") manifests.markStale()
            throw e
        }
        throw problem()
    }

    /** 1.4.4 step 3: E109 before the whole body is read. */
    private fun readEnvelope(response: Response): ByteArray {
        val body = response.body ?: return ByteArray(0)
        if (body.contentLength() > maxResponseSize) throw tooLarge()
        val buffer = body.source().readUpTo(maxResponseSize + 1)
        if (buffer.size > maxResponseSize) throw tooLarge()
        return buffer.readByteArray()
    }

    private fun tooLarge() = EnvelopeIOException("E109", "the response is larger than maxResponseSize")
}

/** The body of [request], if version 1 can seal it; otherwise the request is not sent. */
private fun sealableBody(request: Request): RequestBody {
    val body = request.body ?: throw IOException("a request without a body cannot be sealed")
    val refusal =
        when {
            // Written while the response is read, so it cannot be sealed as a whole.
            body.isDuplex() -> "a duplex request body cannot be sealed"
            // It would describe the envelope on the wire, and nothing would bind it to the plaintext.
            request.headers(CONTENT_ENCODING).any { !it.equals("identity", ignoreCase = true) } ->
                "a request with a Content-Encoding cannot be sealed"
            else -> return body
        }
    throw IOException(refusal)
}

/** The origin-form target that OkHttp writes on the wire (1.3.3). */
private fun target(url: HttpUrl): String = url.encodedPath + url.encodedQuery?.let { "?$it" }.orEmpty()

private fun Response.joined(name: String): String? = headers(name).takeIf { it.isNotEmpty() }?.joinToString(", ")

/** At most [MAX_PROBLEM_READ] bytes; E313 if the body is cut short, by its headers alone. */
private fun readProblem(response: Response): ByteArray =
    try {
        (response.body?.source()?.readUpTo(MAX_PROBLEM_READ) ?: Buffer()).readByteArray()
    } catch (e: IOException) {
        throw problem().apply { initCause(e) }
    }

private fun problem() = EnvelopeIOException("E313", "the server sent an unencrypted error response")

/** OkHttp hands only an [IOException] to `Callback.onFailure`; others crash its thread. */
@Suppress("TooGenericExceptionCaught")
private inline fun <T> asIOException(
    message: String,
    block: () -> T,
): T =
    try {
        block()
    } catch (e: IOException) {
        throw e
    } catch (e: Exception) {
        throw IOException(message, e)
    }

/**
 * One-shot, so that OkHttp itself does not send it again: it repeats a request after a 503
 * with `Retry-After: 0`, a 408 or an authenticator's answer, some of them even with retries
 * turned off.
 */
private class EnvelopeBody(
    private val envelope: ByteArray,
) : RequestBody() {
    override fun contentType(): MediaType = REQUEST_TYPE

    override fun contentLength(): Long = envelope.size.toLong()

    override fun isOneShot(): Boolean = true

    override fun writeTo(sink: BufferedSink) {
        sink.write(envelope)
    }
}
