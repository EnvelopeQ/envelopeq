package dev.envelopeq.okhttp

import okhttp3.Interceptor
import okhttp3.Response
import okhttp3.ResponseBody
import okio.Buffer
import okio.BufferedSource
import okio.ForwardingSource
import okio.buffer
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** What the interceptor gave to `seal`; also the context of the sealed request. */
internal class SealCall(
    val manifest: VerifiedManifest,
    val method: String,
    val target: String,
    val contentType: String?,
    /** The array itself, which the interceptor overwrites after the seal. */
    val givenBody: ByteArray,
) : AutoCloseable {
    /** The body as it was during the seal. */
    val body: ByteArray = givenBody.copyOf()
    val closed = AtomicBoolean()

    override fun close() = closed.set(true)
}

/** What the interceptor gave to `open`. */
internal class OpenCall(
    val context: Any,
    val head: ResponseHead,
    val body: ByteArray,
)

/**
 * A codec without cryptography. The envelope is a fixed test pattern that does not depend on the
 * plaintext; the header checks follow 1.4.4 steps 1 and 2 as the core does.
 */
internal class FakeCodec : EnvelopeCodec {
    val sealed: MutableList<SealCall> = mutableListOf()
    val opened: MutableList<OpenCall> = mutableListOf()
    var sealFailure: Exception? = null
    var openFailure: Exception? = null

    /** The server code of an unencrypted error response. */
    var serverCode: String? = null

    /** Breaks the contract of [open]: an unencrypted error response "opens". */
    var openProblems: Boolean = false
    var plaintext: ByteArray = "opened".toByteArray()

    /** The array that the last [open] returned, which the interceptor overwrites. */
    var returned: ByteArray? = null

    override fun seal(
        manifest: VerifiedManifest,
        method: String,
        target: String,
        contentType: String?,
        body: ByteArray,
    ): Sealed {
        val call = SealCall(manifest, method, target, contentType, body)
        sealed += call
        sealFailure?.let { throw it }
        return Sealed(ENVELOPE, call)
    }

    override fun checkHeaders(head: ResponseHead): ResponseKind {
        val type = head.contentType.orEmpty()
        if (type.substringBefore(';').trim().equals("application/problem+json", ignoreCase = true)) {
            return ResponseKind.PROBLEM
        }
        if (type != "application/envelopeq-response") throw EnvelopeIOException("E108", "test")
        if (head.contentEncoding?.equals("identity", ignoreCase = true) == false) {
            throw EnvelopeIOException("E110", "test")
        }
        return ResponseKind.ENVELOPE
    }

    override fun open(
        context: AutoCloseable,
        head: ResponseHead,
        body: ByteArray,
    ): ByteArray {
        opened += OpenCall(context, head, body)
        openFailure?.let { throw it }
        if (checkHeaders(head) == ResponseKind.PROBLEM && !openProblems) {
            throw EnvelopeIOException("E313", "test", serverCode)
        }
        return plaintext.copyOf().also { returned = it }
    }

    companion object {
        /** A fixed test pattern, not a real envelope. */
        val ENVELOPE: ByteArray = ByteArray(96) { 0x45 }
    }
}

/**
 * Sits inside the [EnvelopeInterceptor] and counts what it takes from the response body. A
 * buffered source asks for up to one segment (8 192 bytes) at a time, so a bounded read of `n`
 * bytes counts at most `n + 8192`; a body that is not read counts 0.
 */
internal class BodyProbe : Interceptor {
    val bytesRead = AtomicLong()
    val closed = AtomicBoolean()

    override fun intercept(chain: Interceptor.Chain): Response {
        val response = chain.proceed(chain.request())
        closed.set(false)
        val body = response.body!!
        val source =
            object : ForwardingSource(body.source()) {
                override fun read(
                    sink: Buffer,
                    byteCount: Long,
                ): Long = super.read(sink, byteCount).also { if (it > 0) bytesRead.addAndGet(it) }

                override fun close() {
                    closed.set(true)
                    super.close()
                }
            }.buffer()
        val counted =
            object : ResponseBody() {
                override fun contentType() = body.contentType()

                override fun contentLength() = body.contentLength()

                override fun source(): BufferedSource = source
            }
        return response.newBuilder().body(counted).build()
    }

    companion object {
        const val SEGMENT: Long = 8_192
    }
}
