package dev.envelopeq.demobank.api

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.mockwebserver.SocketPolicy
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.TimeUnit

class DemoApiTest {
    private lateinit var server: MockWebServer
    private lateinit var api: DemoApi

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
        val client = OkHttpClient.Builder().readTimeout(2, TimeUnit.SECONDS).build()
        api = DemoApi(server.url("/"), client)
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    private fun json(
        status: Int,
        body: String,
    ) = MockResponse().setResponseCode(status).setHeader("Content-Type", "application/json").setBody(body)

    private fun RecordedRequest.jsonBody(): JsonObject = Json.parseToJsonElement(body.readUtf8()).jsonObject

    private val payment =
        PaymentRequest(
            fromAccountId = "acc-1",
            toIban = "DE89370400440532013000",
            amountMinor = 1250,
            currency = "EUR",
            reference = "demo",
        )

    @Test
    fun accountsSendsGetAndParsesTheList() =
        runTest {
            server.enqueue(
                json(200, """{"accounts":[{"id":"acc-1","name":"Checking","balanceMinor":125000,"currency":"EUR"}]}"""),
            )

            val result = api.accounts()

            assertEquals(ApiResult.Success(listOf(Account("acc-1", "Checking", 125000, "EUR"))), result)
            val request = server.takeRequest()
            assertEquals("GET", request.method)
            assertEquals("/accounts", request.path)
            assertEquals(0L, request.bodySize)
        }

    @Test
    fun paySendsJsonWithIntegerAmountAndParsesTheAnswer() =
        runTest {
            server.enqueue(json(201, """{"paymentId":"pay-7","status":"accepted"}"""))

            val result = api.pay(payment)

            assertEquals(ApiResult.Success(PaymentResponse("pay-7", "accepted")), result)
            val request = server.takeRequest()
            assertEquals("POST", request.method)
            assertEquals("/payments", request.path)
            assertTrue(request.getHeader("Content-Type").orEmpty().startsWith("application/json"))
            val body = request.jsonBody()
            assertEquals(setOf("fromAccountId", "toIban", "amountMinor", "currency", "reference"), body.keys)
            val amount = body.getValue("amountMinor") as JsonPrimitive
            assertFalse("amountMinor must be a number, not a string", amount.isString)
            assertEquals("1250", amount.content)
            assertEquals(1250L, amount.long)
            assertEquals("demo", body.getValue("reference").jsonPrimitive.content)
        }

    @Test
    fun verifyPinSendsThePinAndParsesTheVerdict() =
        runTest {
            server.enqueue(json(200, """{"verified":true}"""))
            server.enqueue(json(200, """{"verified":false}"""))

            assertEquals(ApiResult.Success(true), api.verifyPin("0000"))
            assertEquals(ApiResult.Success(false), api.verifyPin("1111"))

            val first = server.takeRequest()
            assertEquals("POST", first.method)
            assertEquals("/pin/verify", first.path)
            assertTrue(first.getHeader("Content-Type").orEmpty().startsWith("application/json"))
            assertEquals(JsonObject(mapOf("pin" to JsonPrimitive("0000"))), first.jsonBody())
            assertEquals(JsonObject(mapOf("pin" to JsonPrimitive("1111"))), server.takeRequest().jsonBody())
        }

    @Test
    fun pinRequestToStringHidesThePin() {
        assertFalse(PinRequest("4821").toString().contains("4821"))
    }

    @Test
    fun clientErrorWithCodeMapsToHttpError() =
        runTest {
            server.enqueue(json(422, """{"code":"insufficient_funds","message":"Not enough money"}"""))

            assertEquals(ApiResult.HttpError(422, "insufficient_funds"), api.pay(payment))
        }

    @Test
    fun errorWithoutJsonBodyMapsToHttpErrorWithoutCode() =
        runTest {
            server.enqueue(MockResponse().setResponseCode(500).setBody("<html>oops</html>"))

            assertEquals(ApiResult.HttpError(500, null), api.accounts())
        }

    @Test
    fun droppedConnectionMapsToNetworkError() =
        runTest {
            // Two drops: OkHttp may retry once on a fresh connection, and the test must not
            // pass on a read timeout against an empty queue instead.
            server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AT_START))
            server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AT_START))

            val result = api.accounts()

            assertTrue(result is ApiResult.NetworkError)
            assertFalse((result as ApiResult.NetworkError).kind == "SocketTimeoutException")
        }

    @Test
    fun malformedSuccessBodyMapsToMalformedResponse() =
        runTest {
            server.enqueue(json(200, "not json"))
            server.enqueue(json(200, """{"accounts":[{"id":"acc-1"}]}"""))
            server.enqueue(json(201, """{"paymentId":"p","status":"accepted","extra":1}"""))

            assertEquals(ApiResult.MalformedResponse(200), api.accounts())
            assertEquals(ApiResult.MalformedResponse(200), api.accounts())
            // Unknown fields are ignored, so the server can add fields without breaking the app.
            assertEquals(ApiResult.Success(PaymentResponse("p", "accepted")), api.pay(payment))
        }

    @Test
    fun errorsCarryNoBody() =
        runTest {
            server.enqueue(json(400, """{"code":"bad_request","message":"secret-canary-123"}"""))

            val result = api.pay(payment)

            assertFalse(result.toString().contains("secret-canary-123"))
        }

    /** A JSON object that parses as `{"accounts":[]}` (unknown keys ignored) and is exactly [size] bytes. */
    private fun accountsBodyOfSize(size: Long): String {
        val prefix = """{"accounts":[],"pad":""""
        val suffix = "\"}"
        return prefix + "x".repeat((size - prefix.length - suffix.length).toInt()) + suffix
    }

    @Test
    fun successBodyAtTheLimitIsRead() =
        runTest {
            server.enqueue(json(200, accountsBodyOfSize(MAX_BODY_BYTES)))

            assertEquals(ApiResult.Success(emptyList<Account>()), api.accounts())
        }

    @Test
    fun oversizeSuccessBodyMapsToMalformedResponse() =
        runTest {
            val body = accountsBodyOfSize(MAX_BODY_BYTES + 1)
            // Once with Content-Length, once chunked (no length known up front).
            server.enqueue(json(200, body))
            server.enqueue(
                MockResponse()
                    .setResponseCode(
                        200,
                    ).setHeader("Content-Type", "application/json")
                    .setChunkedBody(body, 4096),
            )

            assertEquals(ApiResult.MalformedResponse(200), api.accounts())
            assertEquals(ApiResult.MalformedResponse(200), api.accounts())
        }

    @Test
    fun oversizeErrorBodyMapsToHttpErrorWithoutCode() =
        runTest {
            val pad = "x".repeat(MAX_BODY_BYTES.toInt())
            server.enqueue(json(422, """{"code":"insufficient_funds","pad":"$pad"}"""))

            assertEquals(ApiResult.HttpError(422, null), api.pay(payment))
        }

    @Test
    fun errorCodeIsKeptOnlyIfItIsAShortIdentifier() =
        runTest {
            val longest = "a".repeat(64)
            server.enqueue(json(400, """{"code":"$longest"}"""))
            server.enqueue(json(400, """{"code":"${"a".repeat(65)}"}"""))
            server.enqueue(json(400, """{"code":"echo of request data"}"""))
            server.enqueue(json(400, """{"code":""}"""))

            assertEquals(ApiResult.HttpError(400, longest), api.accounts())
            assertEquals(ApiResult.HttpError(400, null), api.accounts())
            assertEquals(ApiResult.HttpError(400, null), api.accounts())
            assertEquals(ApiResult.HttpError(400, null), api.accounts())
        }

    @Test
    fun cancellingTheCallerCancelsTheHttpCall() =
        runBlocking {
            // The answer would come after the 2 s read timeout, but within the 5 s that shutdown()
            // waits for the server. A cancelled caller must not wait for the timeout.
            server.enqueue(json(200, """{"accounts":[]}""").setHeadersDelay(3, TimeUnit.SECONDS))
            val job = launch(Dispatchers.Default) { api.accounts() }
            assertNotNull(server.takeRequest(2, TimeUnit.SECONDS))

            val start = System.nanoTime()
            job.cancelAndJoin()
            val elapsedMs = (System.nanoTime() - start) / 1_000_000

            assertTrue("cancel took $elapsedMs ms", elapsedMs < 1000)
        }
}
