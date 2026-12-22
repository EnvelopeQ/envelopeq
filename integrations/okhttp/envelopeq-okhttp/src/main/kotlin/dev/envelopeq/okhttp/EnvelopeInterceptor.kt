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
        val (sealedRequest, context) = asIOException("sealing the request failed") { seal(request) }
        return chain.proceed(sealedRequest).use { response ->
            asIOException("opening the response failed") { open(request, context, response) }
        }
    }

    private fun seal(request: Request): Pair<Request, Any> {
        val body = request.body ?: throw IOException("a request without a body cannot be sealed")
        // A duplex body is written while the response is read; it cannot be sealed as a whole.
        if (body.isDuplex()) throw IOException("a duplex request body cannot be sealed")
        // As OkHttp does: the type of the body wins over a Content-Type header.
        val contentType = body.contentType()?.toString() ?: request.header(CONTENT_TYPE)
        val plaintext = Buffer().also { body.writeTo(it) }.readByteArray()
        val sealed =
            codec.seal(manifests.current(), request.method, target(request.url), contentType, plaintext)
        val builder =
            request
                .newBuilder()
                .method(request.method, EnvelopeBody(sealed.envelope))
                .header(CONTENT_TYPE, REQUEST_TYPE.toString())
                .header("Accept-Encoding", "identity")
                .removeHeader(ENVELOPEQ_CONTENT_TYPE)
                .tag(SendOnce::class.java, SendOnce())
        if (contentType != null) builder.header(ENVELOPEQ_CONTENT_TYPE, contentType)
        return builder.build() to sealed.context
    }

    /** The origin-form target that OkHttp writes on the wire (1.3.3). */
    private fun target(url: HttpUrl): String = url.encodedPath + url.encodedQuery?.let { "?$it" }.orEmpty()

    /** 1.4.4, in its order; stops at the first failure. */
    private fun open(
        request: Request,
        context: Any,
        response: Response,
    ): Response {
        val head =
            ResponseHead(
                response.code,
                response.joined(CONTENT_TYPE),
                response.joined("Content-Encoding"),
                response.joined(ENVELOPEQ_CONTENT_TYPE),
            )
        val plaintext =
            when (codec.checkHeaders(head)) {
                ResponseKind.PROBLEM -> failWithProblem(context, head, response)
                ResponseKind.ENVELOPE -> codec.open(context, head, readEnvelope(response))
            }
        val headers =
            response.headers
                .newBuilder()
                .removeAll(CONTENT_TYPE)
                .removeAll("Content-Length")
                .add("Content-Length", plaintext.size.toString())
        // The checked `add` rejects a non-ASCII value with a RuntimeException.
        head.envelopeqContentType?.let { headers.addUnsafeNonAscii(CONTENT_TYPE, it) }
        return response
            .newBuilder()
            .request(request)
            .headers(headers.build())
            .body(plaintext.toResponseBody(head.envelopeqContentType?.toMediaTypeOrNull()))
            .build()
    }

    /** An unencrypted error response never succeeds (2.6.2), whatever the codec returns. */
    private fun failWithProblem(
        context: Any,
        head: ResponseHead,
        response: Response,
    ): Nothing {
        val body = response.body?.source()?.readUpTo(MAX_PROBLEM_READ) ?: Buffer()
        try {
            codec.open(context, head, body.readByteArray())
        } catch (e: EnvelopeIOException) {
            // For later requests only; this one is not sent again (2.6.2 rules 2 and 3).
            if (e.code == "E313" && e.serverCode == "E310") manifests.markStale()
            throw e
        }
        throw EnvelopeIOException("E313", "the server sent an unencrypted error response")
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

    private fun Response.joined(name: String): String? = headers(name).takeIf { it.isNotEmpty() }?.joinToString(", ")

    /** OkHttp hands only an [IOException] to `Callback.onFailure`; others crash its thread. */
    @Suppress("TooGenericExceptionCaught")
    private inline fun <T> asIOException(
        message: String,
        block: () -> T,
    ): T =
        try {
            block()
        } catch (e: RuntimeException) {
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

    private companion object {
        const val CONTENT_TYPE = "Content-Type"
        const val ENVELOPEQ_CONTENT_TYPE = "EnvelopeQ-Content-Type"
        val REQUEST_TYPE = "application/envelopeq-request".toMediaType()
    }
}
