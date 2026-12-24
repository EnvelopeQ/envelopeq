package dev.envelopeq.demobank.scenarios

import dev.envelopeq.demobank.api.ApiResult
import dev.envelopeq.demobank.api.DemoApi
import dev.envelopeq.demobank.api.PaymentRequest

/** The scenarios on the Scenarios screen. The M3 E2E (T3.6) runs the same list. */
public enum class Scenario {
    /** `GET /accounts`. */
    ACCOUNTS,

    /** `POST /payments` with fixed demo data. */
    PAYMENT,

    /** `POST /pin/verify` with the configured demo PIN. */
    PIN,

    /** The same payment twice with identical bytes. With the SDK the second must fail with `E4xx`. */
    REPLAY,

    /**
     * A payment whose `reference` is a testbed canary, with surrounding whitespace trimmed (a pasted value
     * often ends in a newline). Without the SDK it shows up in the gateway log.
     */
    CANARY,
}

/** Writes one outcome line. It never receives a body, the PIN or the canary. */
public fun interface OutcomeLog {
    /** Writes [line]. */
    public fun write(line: String)
}

/**
 * Runs the demo [Scenario]s over [api]. Each run returns a short outcome (`ok`, `error 422 code`)
 * and writes `scenario=<name> outcome=<outcome>` to [log]. Bodies are never shown or logged.
 *
 * ```
 * val outcome = Scenarios(api, pin = "1234") { Log.i("demobank", it) }.run(Scenario.REPLAY)
 * ```
 */
public class Scenarios(
    private val api: DemoApi,
    private val pin: String,
    private val log: OutcomeLog,
) {
    /**
     * Runs [scenario]; [canary] is used only by [Scenario.CANARY], trimmed, as the payment `reference`.
     * The PIN check reads `ok verified=<b>`; every other success reads `ok`.
     */
    public suspend fun run(
        scenario: Scenario,
        canary: String = "",
    ): String {
        val outcome =
            when (scenario) {
                Scenario.ACCOUNTS -> outcome(api.accounts())
                Scenario.PAYMENT -> outcome(api.pay(DEMO_PAYMENT))
                Scenario.PIN -> pinOutcome(api.verifyPin(pin))
                Scenario.REPLAY -> replay()
                Scenario.CANARY ->
                    if (canary.isBlank()) {
                        "error no canary"
                    } else {
                        outcome(api.pay(DEMO_PAYMENT.copy(reference = canary.trim())))
                    }
            }
        log.write("scenario=${scenario.name.lowercase()} outcome=$outcome")
        return outcome
    }

    /** One request object, serialized the same way twice, so both bodies are byte-identical. */
    private suspend fun replay(): String {
        val payment = DEMO_PAYMENT.copy(reference = "replay")
        val first = outcome(api.pay(payment))
        val second = outcome(api.pay(payment))
        return "first $first, second $second"
    }

    private companion object {
        val DEMO_PAYMENT =
            PaymentRequest(
                fromAccountId = "acc-1",
                toIban = "DE89370400440532013000",
                amountMinor = 1250,
                currency = "EUR",
                reference = "demo",
            )
    }
}

/** Like [outcome], but a success reads `ok verified=<b>`: a wrong PIN is a success with `false`. */
internal fun pinOutcome(result: ApiResult<Boolean>): String =
    if (result is ApiResult.Success) "ok verified=${result.value}" else outcome(result)

/**
 * A short, body-free text for [result]: `ok`, `error <status> [code]`, `error network <kind>` or
 * `error malformed <status>`. It never looks at the success value.
 */
internal fun outcome(result: ApiResult<*>): String =
    when (result) {
        is ApiResult.Success -> "ok"
        is ApiResult.HttpError -> listOfNotNull("error", result.status, result.code).joinToString(" ")
        is ApiResult.NetworkError -> "error network ${result.kind}"
        is ApiResult.MalformedResponse -> "error malformed ${result.status}"
    }
