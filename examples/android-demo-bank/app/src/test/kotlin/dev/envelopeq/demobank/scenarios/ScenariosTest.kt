package dev.envelopeq.demobank.scenarios

import dev.envelopeq.demobank.api.ApiResult
import dev.envelopeq.demobank.api.DemoApi
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.TimeUnit

class ScenariosTest {
    private lateinit var server: MockWebServer
    private val logged = mutableListOf<String>()
    private lateinit var scenarios: Scenarios

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
        val client = OkHttpClient.Builder().readTimeout(2, TimeUnit.SECONDS).build()
        scenarios = Scenarios(DemoApi(server.url("/"), client), pin = PIN) { logged += it }
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    private fun json(
        status: Int,
        body: String,
    ) = MockResponse().setResponseCode(status).setHeader("Content-Type", "application/json").setBody(body)

    private val accepted = json(201, """{"paymentId":"pay-1","status":"accepted"}""")

    @Test
    fun accountsShowsOkOnSuccess() =
        runTest {
            server.enqueue(json(200, """{"accounts":[]}"""))

            assertEquals("ok", scenarios.run(Scenario.ACCOUNTS))
            assertEquals("/accounts", server.takeRequest().path)
        }

    @Test
    fun paymentShowsTheErrorCodeNotTheBody() =
        runTest {
            server.enqueue(json(422, """{"code":"insufficient_funds","message":"secret detail"}"""))

            val outcome = scenarios.run(Scenario.PAYMENT)

            assertEquals("error 422 insufficient_funds", outcome)
            assertEquals("/payments", server.takeRequest().path)
        }

    @Test
    fun pinSendsTheConfiguredPin() =
        runTest {
            server.enqueue(json(200, """{"verified":false}"""))

            assertEquals("ok verified=false", scenarios.run(Scenario.PIN))
            val body = Json.parseToJsonElement(server.takeRequest().body.readUtf8()).jsonObject
            assertEquals(PIN, body.getValue("pin").jsonPrimitive.content)
        }

    @Test
    fun replaySendsTwoRequestsWithIdenticalBodies() =
        runTest {
            server.enqueue(accepted)
            server.enqueue(json(409, """{"code":"E401"}"""))

            val outcome = scenarios.run(Scenario.REPLAY)

            assertEquals("first ok, second error 409 E401", outcome)
            val first = server.takeRequest()
            val second = server.takeRequest()
            assertEquals("/payments", first.path)
            assertEquals("/payments", second.path)
            assertEquals(first.body.readByteString(), second.body.readByteString())
        }

    @Test
    fun canaryGoesOnlyIntoReference() =
        runTest {
            server.enqueue(accepted)

            assertEquals("ok", scenarios.run(Scenario.CANARY, canary = CANARY))
            val body = Json.parseToJsonElement(server.takeRequest().body.readUtf8()).jsonObject
            assertEquals(CANARY, body.getValue("reference").jsonPrimitive.content)
            body.filterKeys { it != "reference" }.values.forEach { assertFalse(CANARY in it.toString()) }
        }

    @Test
    fun aPaddedCanaryIsSentTrimmed() =
        runTest {
            server.enqueue(accepted)

            scenarios.run(Scenario.CANARY, canary = "  $CANARY\n")
            val body = Json.parseToJsonElement(server.takeRequest().body.readUtf8()).jsonObject
            assertEquals(CANARY, body.getValue("reference").jsonPrimitive.content)
        }

    @Test
    fun outcomeOfABooleanSuccessIsPlainOk() {
        // Only the PIN scenario adds `verified=`; another Boolean result must not.
        assertEquals("ok", outcome(ApiResult.Success(true)))
    }

    @Test
    fun canaryWithoutAValueSendsNothing() =
        runTest {
            assertEquals("error no canary", scenarios.run(Scenario.CANARY, canary = " "))
            assertEquals(0, server.requestCount)
        }

    @Test
    fun aDroppedConnectionIsANetworkError() =
        runTest {
            server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AT_START))

            assertTrue(scenarios.run(Scenario.ACCOUNTS).startsWith("error network"))
        }

    @Test
    fun noScenarioLogsABodyThePinOrTheCanary() =
        runTest {
            // The server echoes both secrets in its answers, so a body that reached the log would show.
            val echo = """{"code":"bad","message":"$PIN $CANARY"}"""
            repeat(EXCHANGES) { server.enqueue(json(400, echo)) }

            Scenario.entries.forEach { scenarios.run(it, canary = CANARY) }

            assertEquals(Scenario.entries.size, logged.size)
            logged.forEach { line ->
                assertFalse(line, PIN in line)
                assertFalse(line, CANARY in line)
                assertFalse(line, "message" in line)
            }
        }

    @Test
    fun anErrorCodeThatIsNotAShortIdentifierIsNeverLogged() =
        runTest {
            // `code` is the only server field that reaches the log; the filter must drop these.
            val longCode = "A".repeat(65)
            server.enqueue(json(400, """{"code":"$CANARY"}"""))
            server.enqueue(json(400, """{"code":"$longCode"}"""))

            assertEquals("error 400", scenarios.run(Scenario.PAYMENT))
            assertEquals("error 400", scenarios.run(Scenario.PAYMENT))
            logged.forEach { line ->
                assertFalse(line, CANARY in line)
                assertFalse(line, longCode in line)
            }
        }

    private companion object {
        const val PIN = "9182"
        const val CANARY = "canary-6b1f0c2e9d"

        // accounts, payment, pin, replay (two), canary
        const val EXCHANGES = 6
    }
}
