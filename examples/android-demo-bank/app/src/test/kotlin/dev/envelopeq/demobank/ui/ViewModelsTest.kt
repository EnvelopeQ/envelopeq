package dev.envelopeq.demobank.ui

import dev.envelopeq.demobank.api.Account
import dev.envelopeq.demobank.scenarios.Scenario
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ViewModelsTest {
    private val dispatcher = UnconfinedTestDispatcher()
    private lateinit var server: MockWebServer
    private lateinit var bank: DemoBank

    @Before
    fun setUp() {
        Dispatchers.setMain(dispatcher)
        server = MockWebServer()
        server.start()
        // The blocking HTTP call runs on the test dispatcher, so each action completes before it returns.
        bank = DemoBank(server.url("/").toString(), pin = "1234", io = dispatcher)
    }

    @After
    fun tearDown() {
        server.shutdown()
        Dispatchers.resetMain()
    }

    private fun json(
        status: Int,
        body: String,
    ) = MockResponse().setResponseCode(status).setHeader("Content-Type", "application/json").setBody(body)

    @Test
    fun accountsLoadsTheList() {
        server.enqueue(
            json(200, """{"accounts":[{"id":"acc-1","name":"Checking","balanceMinor":5,"currency":"EUR"}]}"""),
        )
        val vm = AccountsViewModel(bank)

        vm.load()

        assertEquals(AccountsState(listOf(Account("acc-1", "Checking", 5, "EUR")), "ok"), vm.state.value)
    }

    @Test
    fun accountsShowsOnlyTheStatusOfAnError() {
        server.enqueue(json(500, "internal detail"))
        val vm = AccountsViewModel(bank)

        vm.load()

        assertEquals(AccountsState(emptyList(), "error 500"), vm.state.value)
    }

    @Test
    fun payRejectsAnAmountThatIsNotAnInteger() {
        val vm = PayViewModel(bank)

        vm.pay(toIban = "DE89370400440532013000", amount = "12.50", reference = "x")

        assertEquals("error invalid amount", vm.outcome.value)
        assertEquals(0, server.requestCount)
    }

    @Test
    fun paySendsTheAmountInMinorUnits() {
        server.enqueue(json(201, """{"paymentId":"pay-1","status":"accepted"}"""))
        val vm = PayViewModel(bank)

        vm.pay(toIban = "DE89370400440532013000", amount = "1250", reference = "rent")

        assertEquals("ok", vm.outcome.value)
        val body = Json.parseToJsonElement(server.takeRequest().body.readUtf8()).jsonObject
        assertEquals(1250L, body.getValue("amountMinor").jsonPrimitive.long)
        assertEquals("rent", body.getValue("reference").jsonPrimitive.content)
    }

    @Test
    fun pinShowsTheVerdict() {
        server.enqueue(json(200, """{"verified":true}"""))
        val vm = PinViewModel(bank)

        vm.verify("1234")

        assertEquals("ok verified=true", vm.outcome.value)
    }

    @Test
    fun aWrongPinIsShownAsNotVerified() {
        server.enqueue(json(200, """{"verified":false}"""))
        val vm = PinViewModel(bank)

        vm.verify("0000")

        assertEquals("ok verified=false", vm.outcome.value)
    }

    @Test
    fun anInvalidBaseUrlSendsNothing() {
        bank.baseUrl.value = "not a url"
        val vm = AccountsViewModel(bank)

        vm.load()

        assertEquals(AccountsState(emptyList(), "error invalid base URL"), vm.state.value)
        assertEquals(0, server.requestCount)
    }

    @Test
    fun scenariosRecordsTheOutcomeOfEachRun() {
        server.enqueue(json(200, """{"accounts":[]}"""))
        val vm = ScenariosViewModel(bank)

        vm.run(Scenario.ACCOUNTS, canary = "")
        vm.run(Scenario.CANARY, canary = "")

        assertEquals(
            mapOf(Scenario.ACCOUNTS to "ok", Scenario.CANARY to "error no canary"),
            vm.outcomes.value,
        )
    }

    /** A bank whose HTTP calls wait until the scheduler is advanced, to look at a call in flight. */
    private fun pausedBank() =
        DemoBank(server.url("/").toString(), pin = "1234", io = StandardTestDispatcher(dispatcher.scheduler))

    @Test
    fun aSecondTapDuringAPaymentSendsNothing() {
        repeat(2) { server.enqueue(json(201, """{"paymentId":"pay-1","status":"accepted"}""")) }
        val vm = PayViewModel(pausedBank())

        repeat(2) { vm.pay(toIban = "DE89370400440532013000", amount = "1250", reference = "rent") }
        dispatcher.scheduler.advanceUntilIdle()

        assertEquals("ok", vm.outcome.value)
        assertEquals(1, server.requestCount)
    }

    @Test
    fun anInvalidAmountDuringAPaymentIsIgnored() {
        server.enqueue(json(201, """{"paymentId":"pay-1","status":"accepted"}"""))
        val vm = PayViewModel(pausedBank())
        vm.pay(toIban = "DE89370400440532013000", amount = "1250", reference = "rent")

        vm.pay(toIban = "DE89370400440532013000", amount = "abc", reference = "rent")

        assertEquals("running", vm.outcome.value)
        dispatcher.scheduler.advanceUntilIdle()
        assertEquals("ok", vm.outcome.value)
        assertEquals(1, server.requestCount)
    }

    @Test
    fun aNewCallReplacesTheOldOutcomeAtOnce() {
        server.enqueue(json(200, """{"verified":true}"""))
        server.enqueue(json(200, """{"verified":false}"""))
        val vm = PinViewModel(pausedBank())
        vm.verify("1234")
        dispatcher.scheduler.advanceUntilIdle()

        vm.verify("0000")

        assertEquals("running", vm.outcome.value)
        dispatcher.scheduler.advanceUntilIdle()
        assertEquals("ok verified=false", vm.outcome.value)
    }

    @Test
    fun accountsIgnoresASecondTapWhileLoading() {
        repeat(2) { server.enqueue(json(200, """{"accounts":[]}""")) }
        val vm = AccountsViewModel(pausedBank())

        repeat(2) { vm.load() }

        assertEquals("running", vm.state.value.outcome)
        dispatcher.scheduler.advanceUntilIdle()
        assertEquals("ok", vm.state.value.outcome)
        assertEquals(1, server.requestCount)
    }

    @Test
    fun scenariosRunOneAtATime() {
        repeat(2) { server.enqueue(json(200, """{"accounts":[]}""")) }
        val vm = ScenariosViewModel(pausedBank())

        vm.run(Scenario.ACCOUNTS, canary = "")
        vm.run(Scenario.PIN, canary = "")

        assertEquals(mapOf(Scenario.ACCOUNTS to "running"), vm.outcomes.value)
        dispatcher.scheduler.advanceUntilIdle()
        assertEquals(mapOf(Scenario.ACCOUNTS to "ok"), vm.outcomes.value)
        assertEquals(1, server.requestCount)
    }

    @Test
    fun formatMinorIsExact() {
        assertEquals("1250.00", formatMinor(125000))
        assertEquals("-0.05", formatMinor(-5))
        assertEquals("-92233720368547758.08", formatMinor(Long.MIN_VALUE))
    }
}
