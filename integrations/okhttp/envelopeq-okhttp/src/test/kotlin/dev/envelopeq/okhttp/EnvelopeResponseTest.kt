package dev.envelopeq.okhttp

import dev.envelopeq.okhttp.InterceptorFixture.Companion.envelopeResponse
import dev.envelopeq.okhttp.InterceptorFixture.Companion.problem
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.SocketPolicy
import okio.Buffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import java.util.concurrent.TimeUnit

/** The response side of [EnvelopeInterceptor], in the order of 1.4.4, and 2.6.2. */
class EnvelopeResponseTest {
    @get:Rule
    internal val fixture = InterceptorFixture()

    private val server get() = fixture.server
    private val codec get() = fixture.codec
    private val probe get() = fixture.probe

    private fun assertBodyNotRead(case: String) {
        assertEquals("$case: body bytes read", 0L, probe.bytesRead.get())
        assertTrue("$case: response closed", probe.closed.get())
        assertEquals("$case: open calls", 0, codec.opened.size)
    }

    private fun chunked(size: Int) = envelopeResponse().setChunkedBody(Buffer().write(ByteArray(size)), 1_000)

    @Test
    fun openedResponseIsReturned() {
        val type = "application/json; charset=utf-8"
        server.enqueue(
            envelopeResponse()
                .setResponseCode(201)
                .setHeader("EnvelopeQ-Content-Type", type)
                .setHeader("X-Other", "kept"),
        )
        val request = fixture.post()
        fixture.execute(request).use { response ->
            assertEquals(201, response.code)
            assertEquals("kept", response.header("X-Other"))
            assertEquals(listOf(type), response.headers("Content-Type"))
            assertEquals(listOf("6"), response.headers("Content-Length"))
            assertSame("the app's own request", request, response.request)
            val body = response.body!!
            assertEquals(type, body.contentType().toString())
            assertEquals(6L, body.contentLength())
            assertTrue("plaintext", codec.plaintext.contentEquals(body.bytes()))
        }
        val call = codec.opened.single()
        assertSame("context of its request", codec.sealed.single(), call.context)
        assertEquals(201, call.head.status)
        assertEquals(type, call.head.envelopeqContentType)
        assertEquals("the whole body", 64, call.body.size)
        assertTrue("network response closed", probe.closed.get())
    }

    @Test
    fun openedPlaintextCopyIsOverwritten() {
        server.enqueue(envelopeResponse())
        fixture.execute().use { response ->
            assertTrue("overwritten", codec.returned!!.all { it == 0.toByte() })
            assertTrue("the app gets the plaintext", codec.plaintext.contentEquals(response.body!!.bytes()))
        }
    }

    @Test
    fun contextIsClosedWhateverHappensAfterTheSeal() {
        server.enqueue(envelopeResponse())
        fixture.execute().close()
        server.enqueue(envelopeResponse().setHeader("Content-Type", "text/html"))
        fixture.failure("E108")
        server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AT_START))
        fixture.failure("no response")
        assertEquals(listOf(true, true, true), codec.sealed.map { it.closed.get() })
    }

    @Test
    fun chunkedFramingIsNotPassedOn() {
        server.enqueue(chunked(100))
        fixture.execute().use { response ->
            assertNull(response.header("Transfer-Encoding"))
            assertEquals("6", response.header("Content-Length"))
        }
    }

    @Test
    fun problemCutShortIsE313() {
        server.enqueue(problem(500).setSocketPolicy(SocketPolicy.DISCONNECT_DURING_RESPONSE_BODY))
        assertEquals("E313", fixture.failingCode("cut short"))
    }

    @Test
    fun contentTypeIsAbsentWhenTheServerBoundNone() {
        server.enqueue(envelopeResponse())
        fixture.execute().use { response ->
            assertNull(response.header("Content-Type"))
            assertNull(response.body!!.contentType())
        }
        assertNull(
            codec.opened
                .single()
                .head.envelopeqContentType,
        )
    }

    @Test
    fun nonAsciiContentTypeDoesNotCrash() {
        val response = envelopeResponse()
        response.headers =
            response.headers
                .newBuilder()
                .addUnsafeNonAscii("EnvelopeQ-Content-Type", "x/č")
                .build()
        server.enqueue(response)
        fixture.execute().use { assertEquals("x/č", it.header("Content-Type")) }
    }

    @Test
    fun repeatedHeadersReachTheCodecJoined() {
        // Taking only the last value would hide the first one from the checks of 1.4.4.
        server.enqueue(
            envelopeResponse().addHeader("Content-Encoding", "gzip").addHeader("Content-Encoding", "identity"),
        )
        assertEquals("E110", fixture.failingCode("two content codings"))
        server.enqueue(
            envelopeResponse()
                .setHeader("Content-Type", "text/html")
                .addHeader("Content-Type", "application/envelopeq-response"),
        )
        assertEquals("E108", fixture.failingCode("two content types"))
    }

    @Test
    fun oversizeContentLengthIsE109BeforeTheBodyIsRead() {
        server.enqueue(envelopeResponse(1_001))
        assertEquals("E109", fixture.failingCode("oversize", fixture.client(maxResponseSize = 1_000)))
        assertBodyNotRead("oversize")
    }

    @Test
    fun oversizeChunkedBodyIsE109AfterTheLimit() {
        val client = fixture.client(maxResponseSize = 1_000)
        server.enqueue(chunked(100_000))
        assertEquals("E109", fixture.failingCode("far over the limit", client))
        assertTrue("the read stops", probe.bytesRead.get() <= 1_001 + BodyProbe.SEGMENT)
        server.enqueue(chunked(1_001))
        assertEquals("E109", fixture.failingCode("one byte over the limit", client))
        assertEquals("not opened", 0, codec.opened.size)
    }

    @Test
    fun maxResponseSizeReachesOpen() {
        val client = fixture.client(maxResponseSize = 1_000)
        server.enqueue(envelopeResponse(1_000))
        server.enqueue(chunked(1_000))
        repeat(2) { fixture.execute(client = client).close() }
        assertEquals(listOf(1_000, 1_000), codec.opened.map { it.body.size })
    }

    @Test
    fun problemIsE313WhateverItsSize() {
        server.enqueue(problem(100_000))
        assertEquals("E313", fixture.failingCode("large problem", fixture.client(maxResponseSize = 1_000)))
        assertEquals(
            "bytes given to open",
            1_025,
            codec.opened
                .single()
                .body.size,
        )
        assertTrue("the read stops", probe.bytesRead.get() <= 1_025 + BodyProbe.SEGMENT)
        assertTrue("closed", probe.closed.get())
    }

    @Test
    fun problemIsReadAboveASmallResponseLimit() {
        server.enqueue(problem(30))
        assertEquals("E313", fixture.failingCode("small limit", fixture.client(maxResponseSize = 10)))
        assertEquals(
            "maxResponseSize does not apply",
            30,
            codec.opened
                .single()
                .body.size,
        )
    }

    @Test
    fun problemWithAContentEncodingIsE313() {
        server.enqueue(problem().setHeader("Content-Encoding", "gzip"))
        assertEquals("E313", fixture.failingCode("gzip problem"))
        val call = codec.opened.single()
        assertEquals("not decoded", 30, call.body.size)
        assertEquals("gzip", call.head.contentEncoding)
    }

    @Test
    fun problemIsNeverAnOpenedResponse() {
        codec.openProblems = true
        server.enqueue(problem())
        assertEquals("E313", fixture.failingCode("codec returned a plaintext"))
    }

    private fun encryptedProblem() =
        envelopeResponse()
            .setResponseCode(400)
            .setHeader("EnvelopeQ-Content-Type", "application/envelopeq-problem+json")

    @Test
    fun encryptedProblemFailsWithTheAuthenticatedCode() {
        val failure = EnvelopeIOException("E402", "test", authenticated = true)
        codec.openFailure = failure
        server.enqueue(encryptedProblem())
        assertSame("passed on unchanged", failure, fixture.failure("E402"))
        assertEquals("not sent again", 1, server.requestCount)
    }

    @Test
    fun encryptedProblemIsNeverAnOpenedResponse() {
        server.enqueue(encryptedProblem())
        fixture.failure("codec returned a plaintext")
        assertTrue("overwritten", codec.returned!!.all { it == 0.toByte() })
    }

    @Test
    fun openGetsTheTimesOfTheExchangeNotOfTheBody() {
        // 3.6.2 needs the time at which the response arrived; the body here takes longer.
        val bodyDelay = 500L
        server.enqueue(envelopeResponse().setBodyDelay(bodyDelay, TimeUnit.MILLISECONDS))
        val before = System.currentTimeMillis()
        fixture.execute().close()
        val after = System.currentTimeMillis()
        val head = codec.opened.single().head
        assertTrue("sent after the call began", head.sentAtMillis >= before)
        assertTrue("received after it was sent", head.receivedAtMillis >= head.sentAtMillis)
        assertTrue("received before the body", head.receivedAtMillis <= after - bodyDelay / 2)
    }

    @Test
    fun contentEncodingIsE110BeforeTheSizeCheck() {
        server.enqueue(envelopeResponse(1_001).setHeader("Content-Encoding", "gzip"))
        assertEquals("E110", fixture.failingCode("gzip", fixture.client(maxResponseSize = 1_000)))
        assertBodyNotRead("gzip")
    }

    @Test
    fun otherContentTypeIsE108BeforeTheSizeCheck() {
        server.enqueue(envelopeResponse(1_001).setHeader("Content-Type", "text/html"))
        assertEquals("E108", fixture.failingCode("html", fixture.client(maxResponseSize = 1_000)))
        assertBodyNotRead("html")
    }

    @Test
    fun missingContentTypeIsE108() {
        server.enqueue(MockResponse().setBody("x"))
        assertEquals("E108", fixture.failingCode("no type"))
        assertBodyNotRead("no type")
    }

    @Test
    fun failingOpenClosesTheResponse() {
        codec.openFailure = EnvelopeIOException("E202", "test")
        server.enqueue(envelopeResponse())
        assertEquals("E202", fixture.failingCode("open"))
        assertTrue("closed", probe.closed.get())
        codec.openFailure = IllegalStateException("test")
        server.enqueue(envelopeResponse())
        assertFalse("no spec code", fixture.failure("open, not IO") is EnvelopeIOException)
        assertTrue("closed", probe.closed.get())
    }

    @Test
    fun serverCodeE310FetchesTheManifestForALaterRequestAtMostOnceAMinute() {
        val fetches = fixture.source.fetches
        val client = fixture.client()
        codec.serverCode = "E310"

        fun problemCall() {
            server.enqueue(problem())
            assertEquals("E313", fixture.failingCode("E310", client))
        }
        problemCall()
        assertEquals("first fetch", 1, fetches.get())
        problemCall()
        assertEquals("not within 60 s", 1, fetches.get())
        fixture.clock.advance(60)
        problemCall()
        assertEquals("after 60 s", 2, fetches.get())
        problemCall()
        assertEquals("not within 60 s again", 2, fetches.get())
        assertEquals("nothing is sent twice", 4, server.requestCount)
    }

    @Test
    fun otherFailuresDoNotFetchTheManifest() {
        val client = fixture.client()
        codec.serverCode = "E311"
        server.enqueue(problem())
        fixture.failure("server code E311", client)
        codec.openFailure = EnvelopeIOException("E310", "test")
        server.enqueue(envelopeResponse())
        fixture.failure("E310 that is not a server code of E313", client)
        codec.openFailure = null
        fixture.clock.advance(60)
        server.enqueue(envelopeResponse())
        fixture.execute(client = client).close()
        assertEquals(1, fixture.source.fetches.get())
    }
}
