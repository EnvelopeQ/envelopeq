package dev.envelopeq.okhttp

import dev.envelopeq.okhttp.InterceptorFixture.Companion.PLAINTEXT
import dev.envelopeq.okhttp.InterceptorFixture.Companion.envelopeResponse
import okhttp3.Call
import okhttp3.Callback
import okhttp3.MediaType
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okio.Buffer
import okio.BufferedSink
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import java.io.IOException
import java.io.PrintStream
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/** The request side of [EnvelopeInterceptor]: what is sealed, what is sent, failing closed. */
class EnvelopeRequestTest {
    @get:Rule
    internal val fixture = InterceptorFixture()

    private val server get() = fixture.server
    private val codec get() = fixture.codec

    private fun request(url: String): Request.Builder = Request.Builder().url(server.url("/").resolve(url)!!)

    @Test
    fun targetIsTheOneOnTheWire() {
        val targets =
            mapOf(
                "/a%2Fb?x=1" to "/a%2Fb?x=1",
                "/p?" to "/p?",
                "/p" to "/p",
                "/" to "/",
                "/č?q=ž" to "/%C4%8D?q=%C5%BE",
            )
        for ((url, target) in targets) {
            server.enqueue(envelopeResponse())
            fixture.execute(request(url).post(ByteArray(1).toRequestBody()).build()).close()
            assertEquals("sealed target of $url", target, codec.sealed.last().target)
            assertEquals("wire target of $url", target, server.takeRequest().path)
        }
    }

    @Test
    fun methodContentTypeAndBodyReachSealUnchanged() {
        server.enqueue(envelopeResponse())
        val type = "application/json; charset=utf-8"
        val body = PLAINTEXT.toByteArray().toRequestBody(type.toMediaType())
        fixture.execute(request("/p").patch(body).build()).close()
        val call = codec.sealed.single()
        assertEquals("PATCH", call.method)
        assertEquals(type, call.contentType)
        assertTrue("plaintext", PLAINTEXT.toByteArray().contentEquals(call.body))
        val sent = server.takeRequest()
        assertEquals("PATCH", sent.method)
        assertEquals(type, sent.getHeader("EnvelopeQ-Content-Type"))
    }

    @Test
    fun contentTypeHeaderCountsWhenTheBodyHasNoType() {
        server.enqueue(envelopeResponse())
        val body = ByteArray(1).toRequestBody()
        fixture.execute(request("/p").header("Content-Type", "text/x-test").post(body).build()).close()
        assertEquals("text/x-test", codec.sealed.single().contentType)
        val sent = server.takeRequest()
        assertEquals("text/x-test", sent.getHeader("EnvelopeQ-Content-Type"))
        assertEquals(listOf("application/envelopeq-request"), sent.headers.values("Content-Type"))
    }

    @Test
    fun emptyBodyWithoutATypeIsSealedWithoutTheHeader() {
        server.enqueue(envelopeResponse())
        // A value set by the app must not reach the server: it is not the one that is bound.
        val request = request("/p").header("EnvelopeQ-Content-Type", "text/x-other").delete().build()
        fixture.execute(request).close()
        val call = codec.sealed.single()
        assertEquals("DELETE", call.method)
        assertNull("no content type", call.contentType)
        assertEquals("empty plaintext", 0, call.body.size)
        assertNull(server.takeRequest().getHeader("EnvelopeQ-Content-Type"))
    }

    @Test
    fun onlyTheEnvelopeIsOnTheWire() {
        server.enqueue(envelopeResponse())
        val request =
            fixture
                .post()
                .newBuilder()
                .header("Accept-Encoding", "br")
                .header("X-App", "kept")
                .build()
        fixture.execute(request).close()
        val sent = server.takeRequest()
        assertEquals("application/envelopeq-request", sent.getHeader("Content-Type"))
        assertEquals(listOf("identity"), sent.headers.values("Accept-Encoding"))
        assertEquals("kept", sent.getHeader("X-App"))
        assertEquals("application/json", sent.getHeader("EnvelopeQ-Content-Type"))
        assertEquals(FakeCodec.ENVELOPE.size.toString(), sent.getHeader("Content-Length"))
        assertTrue("body is the envelope", FakeCodec.ENVELOPE.contentEquals(sent.body.readByteArray()))
    }

    @Test
    fun requestWithoutABodyIsNotSent() {
        // Spec 1.6: version 1 has no envelope for it, and 2.3.4 forbids sending it without one.
        for (method in listOf("GET", "HEAD", "DELETE")) {
            fixture.failure(method, request = request("/p").method(method, null).build())
        }
        assertEquals(0, server.requestCount)
        assertEquals(0, codec.sealed.size)
    }

    @Test
    fun duplexBodyIsNotSent() {
        val duplex =
            object : RequestBody() {
                override fun contentType(): MediaType? = null

                override fun isDuplex() = true

                override fun writeTo(sink: BufferedSink) = Unit
            }
        fixture.failure("duplex", request = request("/p").post(duplex).build())
        assertEquals(0, server.requestCount)
        assertEquals(0, codec.sealed.size)
    }

    @Test
    fun manifestFetchFailureSendsNothing() {
        fixture.source.fail = true
        fixture.failure("fetch")
        assertEquals(0, server.requestCount)
        assertEquals("not sealed", 0, codec.sealed.size)
    }

    @Test
    fun verifierFailureSendsNothing() {
        fixture.verifier.failVerify = true
        assertEquals("E303", fixture.failingCode("verify"))
        assertEquals(0, server.requestCount)
    }

    @Test
    fun sealFailureSendsNothing() {
        codec.sealFailure = EnvelopeIOException("E308", "test")
        assertEquals("E308", fixture.failingCode("seal"))
        codec.sealFailure = IllegalStateException("test")
        assertFalse("no spec code", fixture.failure("seal, not IO") is EnvelopeIOException)
        codec.sealFailure = Exception("test, a checked type as a binding may throw")
        assertFalse("no spec code", fixture.failure("seal, checked") is EnvelopeIOException)
        assertEquals(0, server.requestCount)
    }

    @Test
    fun plaintextCopyIsOverwritten() {
        // Spec 1.7 rule 1, for a body of several okio segments, after a seal and a failed seal.
        val body = ByteArray(20_000) { 0x33 }
        val request = request("/p").post(body.toRequestBody()).build()
        server.enqueue(envelopeResponse())
        fixture.execute(request).close()
        assertTrue("sealed as given", body.contentEquals(codec.sealed.single().body))
        codec.sealFailure = EnvelopeIOException("E308", "test")
        fixture.failure("seal", request = request)
        assertEquals(2, codec.sealed.size)
        assertTrue("overwritten", codec.sealed.all { call -> call.givenBody.all { it == 0.toByte() } })
        assertTrue("the app's body is not changed", body.all { it == 0x33.toByte() })
    }

    @Test
    fun takeAndClearOverwritesTheBuffer() {
        val buffer = Buffer().write(ByteArray(20_000) { 0x33 })
        val segments = mutableListOf<ByteArray>()
        buffer.readUnsafe().use { cursor -> while (cursor.next() != -1) segments += cursor.data!! }
        assertEquals("bytes taken", 20_000, buffer.takeAndClear().count { it == 0x33.toByte() })
        assertEquals("buffer is empty", 0L, buffer.size)
        assertTrue("segments", segments.size > 1 && segments.all { s -> s.none { it == 0x33.toByte() } })
    }

    @Test
    fun bodyThatCannotFitAnEnvelopeIsE102AndNotReadWhole() {
        var written = 0L
        val endless =
            object : RequestBody() {
                override fun contentType(): MediaType? = null

                override fun writeTo(sink: BufferedSink) {
                    val chunk = ByteArray(10_000)
                    while (written < 100_000_000) {
                        sink.write(chunk)
                        written += chunk.size
                    }
                }
            }
        val e = fixture.failure("too large", request = request("/p").post(endless).build())
        assertEquals("E102", (e as? EnvelopeIOException)?.code)
        assertTrue("stops at the limit", written <= MAX_ENVELOPE + 20_000)
        assertEquals(0, server.requestCount)
    }

    /** A body without a type that declares [length] (-1 is unknown) and that [write] writes. */
    private fun body(
        length: Long = -1,
        write: (BufferedSink) -> Unit,
    ): RequestBody =
        object : RequestBody() {
            override fun contentType(): MediaType? = null

            override fun contentLength(): Long = length

            override fun writeTo(sink: BufferedSink) = write(sink)
        }

    @Test
    fun bodyThatClosesItsSinkIsSealed() {
        // Stream serializers often do; plain OkHttp accepts it.
        server.enqueue(envelopeResponse())
        val closing = body { sink -> sink.outputStream().writer().use { it.write(PLAINTEXT) } }
        fixture.execute(request("/p").post(closing).build()).close()
        assertTrue("whole plaintext", PLAINTEXT.toByteArray().contentEquals(codec.sealed.single().body))
    }

    @Test
    fun bodyThatHidesTheSizeFailureIsNotSealedInPart() {
        // PrintStream swallows the IOException of the limit, and so does its close.
        val hiding =
            body { sink ->
                PrintStream(sink.outputStream()).use { it.write(ByteArray(MAX_ENVELOPE.toInt() + 1)) }
            }
        val e = fixture.failure("hidden", request = request("/p").post(hiding).build())
        assertEquals("E102", (e as? EnvelopeIOException)?.code)
        assertEquals(0, codec.sealed.size)
        assertEquals(0, server.requestCount)
    }

    @Test
    fun bodyIsNotReadWithoutAManifest() {
        // The fetch can take 30 s; no plaintext copy waits in memory for it.
        fixture.source.fail = true
        var read = false
        fixture.failure("fetch", request = request("/p").post(body { read = true }).build())
        assertFalse("body read", read)
    }

    @Test
    fun bodyThatDoesNotMatchItsLengthIsNotSent() {
        // Plain OkHttp fails such a call; a sealed part would be a valid envelope for the server.
        val size = PLAINTEXT.length.toLong()
        for ((case, length) in mapOf("too short" to size + 1, "too long" to size - 1, "not empty" to 0L)) {
            val wrong = body(length) { it.writeUtf8(PLAINTEXT) }
            fixture.failure(case, request = request("/p").post(wrong).build())
        }
        assertEquals(0, codec.sealed.size)
        assertEquals(0, server.requestCount)
    }

    @Test
    fun manifestThatExpiresWhileTheBodyIsWrittenIsNotUsed() {
        // The recheck of 2.3.4 right before the seal, not only the one before the body is read.
        val slow =
            body { sink ->
                sink.writeUtf8(PLAINTEXT)
                fixture.clock.advance(fixture.verifier.lifetime + 1)
                fixture.source.fail = true
            }
        fixture.failure("expired", request = request("/p").post(slow).build())
        assertEquals("fetched before the body and again after it", 2, fixture.source.fetches.get())
        assertEquals(0, codec.sealed.size)
        assertEquals(0, server.requestCount)
    }

    @Test
    fun contentTypeIsBoundAsItIsSent() {
        // OkHttp trims a header value; the server binds what it receives (1.3.3).
        server.enqueue(envelopeResponse())
        val body = ByteArray(1).toRequestBody("application/json; ".toMediaType())
        fixture.execute(request("/p").post(body).build()).close()
        assertEquals(server.takeRequest().getHeader("EnvelopeQ-Content-Type"), codec.sealed.single().contentType)
    }

    @Test
    fun requestWithAContentEncodingIsNotSent() {
        val request =
            fixture
                .post()
                .newBuilder()
                .header("Content-Encoding", "gzip")
                .build()
        fixture.failure("gzip request", request = request)
        assertEquals(0, server.requestCount)
        assertEquals(0, codec.sealed.size)
    }

    @Test
    fun everySendIsSealedAgain() {
        repeat(2) { server.enqueue(envelopeResponse()) }
        val client = fixture.client()
        val first = fixture.execute(client = client).apply { close() }
        // A request taken from a response is the app's own one, not the sealed one.
        fixture.execute(first.request, client).close()
        assertEquals("sealed for each send", 2, codec.sealed.size)
        assertTrue("same plaintext", codec.sealed[0].body.contentEquals(codec.sealed[1].body))
        assertEquals("one manifest fetch", 1, fixture.source.fetches.get())
    }

    @Test
    fun asyncFailureReachesOnFailure() {
        val failure = IllegalStateException("test")
        codec.sealFailure = failure
        val result = CompletableFuture<IOException?>()
        fixture.client().newCall(fixture.post()).enqueue(
            object : Callback {
                override fun onFailure(
                    call: Call,
                    e: IOException,
                ) {
                    result.complete(e)
                }

                override fun onResponse(
                    call: Call,
                    response: Response,
                ) {
                    response.close()
                    result.complete(null)
                }
            },
        )
        assertSame("cause is kept", failure, result.get(5, TimeUnit.SECONDS)?.cause)
    }
}
