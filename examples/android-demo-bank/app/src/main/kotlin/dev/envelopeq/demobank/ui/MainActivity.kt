package dev.envelopeq.demobank.ui

import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.lifecycle.ViewModel

/**
 * Entry point. The base URL defaults to the testbed gateway as seen from the emulator.
 * Intent extras `baseUrl` and `pin` override the defaults, and `canary` fills the canary field (used
 * by T3.6). Only outcome lines are logged, never a body, the PIN or a canary.
 */
public class MainActivity : ComponentActivity() {
    private val holder: BankHolder by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Kept across rotation, so the screens' view models and the base URL field share one DemoBank.
        val bank =
            holder.bank ?: DemoBank(
                baseUrl =
                    savedInstanceState?.getString(STATE_BASE_URL)
                        ?: intent.getStringExtra("baseUrl")
                        ?: DEFAULT_BASE_URL,
                pin = intent.getStringExtra("pin") ?: DEMO_PIN,
                canary = intent.getStringExtra("canary").orEmpty(),
                log = { Log.i(TAG, it) },
            ).also { holder.bank = it }
        setContent { MaterialTheme { Surface(Modifier.fillMaxSize()) { DemoBankApp(bank) } } }
    }

    /** Keeps an edited base URL when the process is killed in the background. */
    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        holder.bank?.let { outState.putString(STATE_BASE_URL, it.baseUrl.value) }
    }

    private companion object {
        const val TAG = "demobank"
        const val STATE_BASE_URL = "baseUrl"
        const val DEFAULT_BASE_URL = "http://10.0.2.2:8080/"

        // Synthetic test data, the default DEMO_PIN of the T2.11 demo server.
        const val DEMO_PIN = "1234"
    }
}

/** Holds the activity's [DemoBank] across configuration changes. */
internal class BankHolder : ViewModel() {
    var bank: DemoBank? = null
}
