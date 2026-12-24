package dev.envelopeq.demobank.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.envelopeq.demobank.api.Account
import dev.envelopeq.demobank.api.ApiResult
import dev.envelopeq.demobank.api.DemoApi
import dev.envelopeq.demobank.api.PaymentRequest
import dev.envelopeq.demobank.scenarios.OutcomeLog
import dev.envelopeq.demobank.scenarios.Scenario
import dev.envelopeq.demobank.scenarios.Scenarios
import dev.envelopeq.demobank.scenarios.outcome
import dev.envelopeq.demobank.scenarios.pinOutcome
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient

/** Outcome shown when [DemoBank.baseUrl] is not an http(s) URL. */
internal const val INVALID_BASE_URL = "error invalid base URL"

/** Outcome shown while a call is in flight. Taps are ignored until it ends. */
internal const val RUNNING = "running"

/**
 * App-wide state shared by the screens: the editable [baseUrl] and one [OkHttpClient]
 * (T3.3 adds the EnvelopeQ interceptor to it). [pin] is the synthetic demo PIN for the PIN scenario,
 * [canary] the initial text of the canary field.
 */
public class DemoBank(
    baseUrl: String,
    internal val pin: String,
    internal val canary: String = "",
    private val log: OutcomeLog = OutcomeLog {},
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val client: OkHttpClient = OkHttpClient(),
) {
    /** The demo API root, for example `http://10.0.2.2:8080/`. Edited on the settings field. */
    public val baseUrl: MutableStateFlow<String> = MutableStateFlow(baseUrl)

    /** A client for the current [baseUrl], or null if it is not a valid URL. */
    internal fun api(): DemoApi? =
        baseUrl.value
            .trim()
            .toHttpUrlOrNull()
            ?.let { DemoApi(it, client, io) }

    internal fun scenarios(): Scenarios? = api()?.let { Scenarios(it, pin, log) }
}

/** What the Accounts screen shows: the last loaded list and the outcome of the last load. */
public data class AccountsState(
    val accounts: List<Account> = emptyList(),
    val outcome: String? = null,
)

/** Accounts screen: loads `GET /accounts`. */
public class AccountsViewModel(
    private val bank: DemoBank,
) : ViewModel() {
    private val mutable = MutableStateFlow(AccountsState())
    private var job: Job? = null

    /** The current screen state. */
    public val state: StateFlow<AccountsState> = mutable.asStateFlow()

    /** Reloads the accounts, unless a load is running. */
    public fun load() {
        if (job?.isActive == true) return
        mutable.value = AccountsState(outcome = RUNNING)
        job =
            viewModelScope.launch {
                val result = bank.api()?.accounts()
                mutable.value =
                    when (result) {
                        null -> AccountsState(outcome = INVALID_BASE_URL)
                        is ApiResult.Success -> AccountsState(result.value, outcome(result))
                        else -> AccountsState(outcome = outcome(result))
                    }
            }
    }
}

/** Base for a screen that runs one call and shows its outcome line. */
public abstract class OutcomeViewModel : ViewModel() {
    private var job: Job? = null

    private val mutableOutcome = MutableStateFlow<String?>(null)

    /** The outcome line of the last call, null before the first. */
    public val outcome: StateFlow<String?> = mutableOutcome.asStateFlow()

    /** Runs [call] and shows the outcome it returns. Does nothing while an earlier call is running. */
    protected fun launchCall(call: suspend () -> String) {
        if (job?.isActive == true) return
        mutableOutcome.value = RUNNING
        job = viewModelScope.launch { mutableOutcome.value = call() }
    }
}

/** Pay screen: `POST /payments` from `acc-1` in EUR. */
public class PayViewModel(
    private val bank: DemoBank,
) : OutcomeViewModel() {
    /** Sends a payment; [amount] must be a positive integer in minor units (cents). */
    public fun pay(
        toIban: String,
        amount: String,
        reference: String,
    ) {
        // Validated inside the call, so a tap during a payment cannot replace its outcome.
        launchCall {
            val minor = amount.trim().toLongOrNull()?.takeIf { it > 0 }
            if (minor == null) {
                "error invalid amount"
            } else {
                val payment = PaymentRequest("acc-1", toIban.trim(), minor, "EUR", reference)
                bank.api()?.pay(payment)?.let(::outcome) ?: INVALID_BASE_URL
            }
        }
    }
}

/** PIN screen: `POST /pin/verify`. The view model does not keep the PIN. */
public class PinViewModel(
    private val bank: DemoBank,
) : OutcomeViewModel() {
    /** Checks [pin] against the server. */
    public fun verify(pin: String) {
        launchCall { bank.api()?.verifyPin(pin)?.let(::pinOutcome) ?: INVALID_BASE_URL }
    }
}

/** Scenarios screen: runs a [Scenario] and keeps the last outcome of each. */
public class ScenariosViewModel(
    private val bank: DemoBank,
) : ViewModel() {
    private val mutable = MutableStateFlow<Map<Scenario, String>>(emptyMap())
    private var job: Job? = null

    /** Last outcome per scenario. */
    public val outcomes: StateFlow<Map<Scenario, String>> = mutable.asStateFlow()

    /**
     * Runs [scenario]; [canary] is the reference for [Scenario.CANARY]. One scenario runs at a time:
     * this does nothing while another is running.
     */
    public fun run(
        scenario: Scenario,
        canary: String,
    ) {
        if (job?.isActive == true) return
        mutable.update { it + (scenario to RUNNING) }
        job =
            viewModelScope.launch {
                val outcome = bank.scenarios()?.run(scenario, canary) ?: INVALID_BASE_URL
                mutable.update { it + (scenario to outcome) }
            }
    }
}
