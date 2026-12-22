package dev.envelopeq.okhttp

import dev.envelopeq.okhttp.InterceptorFixture.Companion.envelopeResponse
import okhttp3.Authenticator
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.SocketPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import java.io.IOException

/** The client settings of 1.4.4 and 3.6.2: no redirect is followed, no envelope is sent twice. */
class ClientSettingsTest {
    @get:Rule
    internal val fixture = InterceptorFixture()

    private val server get() = fixture.server

    private fun redirect(
        code: Int,
        response: MockResponse = envelopeResponse(),
    ) = response.setResponseCode(code).setHeader("Location", server.url("/other"))

    @Test
    fun configureTurnsOffRedirectsAndRetries() {
        val client = fixture.client()
        assertFalse(client.followRedirects)
        assertFalse(client.followSslRedirects)
        assertFalse(client.retryOnConnectionFailure)
    }

    @Test
    fun redirectWithAnEnvelopeIsReturnedAndNotFollowed() {
        for (code in listOf(302, 307)) {
            server.enqueue(redirect(code))
            fixture.execute().use { assertEquals(code, it.code) }
        }
        assertEquals(2, server.requestCount)
        assertEquals(listOf(302, 307), fixture.codec.opened.map { it.head.status })
    }

    @Test
    fun redirectWithoutAnEnvelopeFails() {
        for (code in listOf(302, 307)) {
            server.enqueue(redirect(code, MockResponse()))
            assertEquals("E108", fixture.failingCode("$code"))
        }
        assertEquals(2, server.requestCount)
    }

    /** The first call leaves a pooled connection; by default OkHttp retries a failure on such a one. */
    private fun assertDroppedConnectionIsNotRetried(client: OkHttpClient) {
        server.enqueue(envelopeResponse())
        fixture.execute(client = client).close()
        server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST))
        server.enqueue(envelopeResponse())
        fixture.failure("dropped connection", client)
        assertEquals(2, server.requestCount)
    }

    @Test
    fun droppedConnectionIsNotRetried() = assertDroppedConnectionIsNotRetried(fixture.client())

    @Test
    fun retriesTurnedOnAgainDoNotResend() =
        assertDroppedConnectionIsNotRetried(fixture.client { retryOnConnectionFailure(true) })

    @Test
    fun redirectsTurnedOnAgainDoNotResend() {
        val client = fixture.client { followRedirects(true) }
        server.enqueue(redirect(302))
        server.enqueue(envelopeResponse())
        // OkHttp turns this into a GET without an envelope; the guard stops it.
        assertFalse("not a spec code", fixture.failure("302", client) is EnvelopeIOException)
        assertEquals(1, server.requestCount)
    }

    @Test
    fun status503WithRetryAfterZeroIsNotSentAgain() {
        // OkHttp repeats such a request even with retries turned off.
        server.enqueue(envelopeResponse().setResponseCode(503).setHeader("Retry-After", "0"))
        server.enqueue(envelopeResponse())
        fixture.execute().use { assertEquals(503, it.code) }
        assertEquals(1, server.requestCount)
    }

    @Test
    fun authenticatorDoesNotResend() {
        val client = fixture.client { authenticator(Authenticator { _, response -> response.request }) }
        server.enqueue(envelopeResponse().setResponseCode(401))
        server.enqueue(envelopeResponse())
        fixture.execute(client = client).use { assertEquals(401, it.code) }
        assertEquals(1, server.requestCount)
    }

    @Test
    fun requestBuiltBelowTheInterceptorIsNotSentUnsealed() {
        // An unauthenticated 401 must not make the client send a request without an envelope.
        val fresh = Authenticator { _, response -> Request.Builder().url(response.request.url).build() }
        server.enqueue(MockResponse().setResponseCode(401))
        server.enqueue(envelopeResponse())
        fixture.failure("new request", fixture.client { authenticator(fresh) })
        assertEquals(1, server.requestCount)
    }

    @Test
    fun interceptorThatProceedsTwiceFailsAtTheGuard() {
        val twice =
            Interceptor { chain ->
                chain.proceed(chain.request()).close()
                chain.proceed(chain.request())
            }
        repeat(2) { server.enqueue(envelopeResponse()) }
        fixture.failure("second send", fixture.client { addInterceptor(twice) })
        assertEquals(1, server.requestCount)
    }

    @Test
    fun requestWithAnotherBodyIsNotSentAndDoesNotUseUpTheSealedOne() {
        // An app interceptor below the sealing one: `newBuilder` copies the tag of the sealed request.
        var refused: IOException? = null
        val refresh =
            Interceptor { chain ->
                val credentials = "test-credentials".toRequestBody()
                val request =
                    chain
                        .request()
                        .newBuilder()
                        .url(server.url("/refresh"))
                        .post(credentials)
                        .build()
                refused = assertThrows(IOException::class.java) { chain.proceed(request) }
                chain.proceed(chain.request())
            }
        server.enqueue(envelopeResponse())
        fixture.execute(client = fixture.client { addInterceptor(refresh) }).close()
        assertFalse("not a spec code", refused is EnvelopeIOException)
        assertEquals(1, server.requestCount)
        assertEquals("/p", server.takeRequest().path)
    }

    @Test
    fun invalidMaxResponseSizeIsRejected() {
        for (size in listOf(0L, -1L, Long.MAX_VALUE)) {
            assertThrows("$size", IllegalArgumentException::class.java) { fixture.client(size) }
        }
    }

    @Test
    fun configuringTwiceIsRejected() {
        val configured = fixture.client().newBuilder()
        assertThrows(IllegalArgumentException::class.java) { fixture.configure(configured) }
    }
}
