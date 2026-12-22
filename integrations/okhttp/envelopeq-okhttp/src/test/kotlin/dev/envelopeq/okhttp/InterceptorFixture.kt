package dev.envelopeq.okhttp

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okio.Buffer
import org.junit.Assert.fail
import org.junit.rules.ExternalResource
import java.io.IOException
import java.util.concurrent.TimeUnit

/** A mock server and a configured client on fake seams, for the interceptor tests. */
internal class InterceptorFixture : ExternalResource() {
    val server = MockWebServer()
    val codec = FakeCodec()
    val clock = FakeClock()
    val verifier = FakeVerifier(lifetime = 100_000)
    val source = FakeSource()
    val probe = BodyProbe()
    private val cache =
        ManifestCache("bank.example".toByteArray(), source, verifier, InMemoryManifestStore(), clock)

    override fun before() = server.start()

    override fun after() = server.shutdown()

    /** Configures [builder] with the seams of this fixture. */
    fun configure(
        builder: OkHttpClient.Builder,
        maxResponseSize: Long = DEFAULT_MAX_RESPONSE_SIZE,
    ): OkHttpClient.Builder = EnvelopeOkHttp.configure(builder, cache, codec, maxResponseSize)

    /** A configured client; [change] runs after `configure`, like a later change by the app. */
    fun client(
        maxResponseSize: Long = DEFAULT_MAX_RESPONSE_SIZE,
        change: OkHttpClient.Builder.() -> Unit = {},
    ): OkHttpClient =
        configure(OkHttpClient.Builder().readTimeout(5, TimeUnit.SECONDS), maxResponseSize)
            .addInterceptor(probe)
            .apply(change)
            .build()

    fun post(): Request =
        Request
            .Builder()
            .url(server.url("/p"))
            .post(PLAINTEXT.toByteArray().toRequestBody("application/json".toMediaType()))
            .build()

    fun execute(
        request: Request = post(),
        client: OkHttpClient = client(),
    ): Response = client.newCall(request).execute()

    /** The failure of a call that must fail. */
    fun failure(
        case: String,
        client: OkHttpClient = client(),
        request: Request = post(),
    ): IOException {
        try {
            execute(request, client).close()
        } catch (e: IOException) {
            return e
        }
        fail("$case: the call did not fail")
        error("unreachable")
    }

    /** The spec code of the failure of a call that must fail, or "no code". */
    fun failingCode(
        case: String,
        client: OkHttpClient = client(),
    ): String = (failure(case, client) as? EnvelopeIOException)?.code ?: "no code"

    companion object {
        /** A fixed test text, not real data. */
        const val PLAINTEXT = "test-plaintext"

        fun envelopeResponse(size: Int = 64): MockResponse =
            MockResponse()
                .setHeader("Content-Type", "application/envelopeq-response")
                .setBody(Buffer().write(ByteArray(size) { 0x52 }))

        fun problem(size: Int = 30): MockResponse =
            MockResponse()
                .setResponseCode(400)
                .setHeader("Content-Type", "application/problem+json")
                .setBody("x".repeat(size))
    }
}
