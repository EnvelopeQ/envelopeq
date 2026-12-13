package dev.envelopeq.okhttp

import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy
import okio.Buffer
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.IOException
import java.util.concurrent.TimeUnit

class ManifestFetcherTest {
    private lateinit var server: MockWebServer
    private val client = OkHttpClient.Builder().readTimeout(30, TimeUnit.SECONDS).build()

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    private fun fetcher() = ManifestFetcher(client, server.url("/m"))

    private fun bytes(n: Int) = ByteArray(n) { (it % 251).toByte() }

    private fun expectFailure(
        case: String,
        check: (IOException) -> Unit,
    ) {
        try {
            fetcher().fetch()
            fail("$case: fetch did not fail")
        } catch (e: IOException) {
            check(e)
        }
    }

    @Test
    fun maxManifestBytesArePassedOn() {
        val body = bytes(MAX_MANIFEST)
        server.enqueue(MockResponse().setBody(Buffer().write(body)))
        assertArrayEquals("65 536 bytes", body, fetcher().fetch())
    }

    @Test
    fun chunkedMaxManifestBytesArePassedOn() {
        val body = bytes(MAX_MANIFEST)
        server.enqueue(MockResponse().setChunkedBody(Buffer().write(body), 1_000))
        assertArrayEquals("65 536 chunked bytes", body, fetcher().fetch())
    }

    @Test(timeout = 10_000)
    fun oversizeContentLengthIsE301BeforeTheBodyIsRead() {
        // One byte per second: reading the body would take far longer than the test timeout.
        server.enqueue(
            MockResponse()
                .setBody(Buffer().write(bytes(MAX_MANIFEST + 1)))
                .throttleBody(1, 1, TimeUnit.SECONDS),
        )
        expectFailure("oversize Content-Length") { e ->
            assertEquals("E301", (e as EnvelopeIOException).code)
        }
    }

    @Test
    fun oversizeChunkedBodyIsE301() {
        server.enqueue(MockResponse().setChunkedBody(Buffer().write(bytes(MAX_MANIFEST + 1)), 1_000))
        expectFailure("oversize chunked body") { e ->
            assertEquals("E301", (e as EnvelopeIOException).code)
        }
    }

    @Test
    fun non2xxStatusIsAFetchFailure() {
        server.enqueue(MockResponse().setResponseCode(503).setBody("unavailable"))
        expectFailure("503") { e ->
            assertFalse("not a spec code", e is EnvelopeIOException)
            assertTrue("names the status", e.message.orEmpty().contains("503"))
            assertFalse("no body in the message", e.message.orEmpty().contains("unavailable"))
        }
    }

    @Test
    fun droppedConnectionIsAFetchFailure() {
        server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AT_START))
        expectFailure("dropped connection") { e ->
            assertFalse("not a spec code", e is EnvelopeIOException)
        }
    }

    @Test
    fun fetchIsAPlainGet() {
        server.enqueue(MockResponse().setBody("x"))
        fetcher().fetch()
        val request = server.takeRequest()
        assertEquals("GET", request.method)
        assertEquals("/m", request.path)
        assertNull("not sealed", request.getHeader("Content-Type"))
        assertEquals(0L, request.bodySize)
    }
}
