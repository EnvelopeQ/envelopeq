package dev.envelopeq.demobank.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.envelopeq.demobank.scenarios.Scenario
import java.math.BigDecimal

private val TABS = listOf("Accounts", "Pay", "PIN", "Scenarios")

/** The whole app: the base URL field, then one tab per screen. */
@Composable
public fun DemoBankApp(bank: DemoBank) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    val baseUrl by bank.baseUrl.collectAsState()
    val tabStates = rememberSaveableStateHolder()
    Column(
        // Target SDK 35 draws edge to edge, so keep clear of the system bars and the keyboard.
        Modifier.safeDrawingPadding().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        OutlinedTextField(
            value = baseUrl,
            onValueChange = { bank.baseUrl.value = it },
            label = { Text("Base URL") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        TabRow(selectedTabIndex = tab) {
            TABS.forEachIndexed { i, title -> Tab(selected = tab == i, onClick = { tab = i }, text = { Text(title) }) }
        }
        // Keeps the fields of a tab while another one is shown.
        tabStates.SaveableStateProvider(tab) {
            when (tab) {
                0 -> AccountsScreen(viewModel { AccountsViewModel(bank) })
                1 -> PayScreen(viewModel { PayViewModel(bank) })
                2 -> PinScreen(viewModel { PinViewModel(bank) })
                else -> ScenariosScreen(viewModel { ScenariosViewModel(bank) }, bank.canary)
            }
        }
    }
}

@Composable
private fun AccountsScreen(vm: AccountsViewModel) {
    val state by vm.state.collectAsState()
    Button(onClick = vm::load) { Text("Load accounts") }
    state.accounts.forEach { Text("${it.name}: ${formatMinor(it.balanceMinor)} ${it.currency}") }
    Outcome(state.outcome)
}

@Composable
private fun PayScreen(vm: PayViewModel) {
    val outcome by vm.outcome.collectAsState()
    var iban by rememberSaveable { mutableStateOf("DE89370400440532013000") }
    var amount by rememberSaveable { mutableStateOf("1250") }
    var reference by rememberSaveable { mutableStateOf("demo") }
    Field("To IBAN", iban) { iban = it }
    Field("Amount in cents", amount, KeyboardType.Number) { amount = it }
    Field("Reference", reference) { reference = it }
    Button(onClick = { vm.pay(iban, amount, reference) }) { Text("Pay from acc-1") }
    Outcome(outcome)
}

@Composable
private fun PinScreen(vm: PinViewModel) {
    val outcome by vm.outcome.collectAsState()
    // Not rememberSaveable: the PIN must not go into the saved instance state.
    var pin by remember { mutableStateOf("") }
    OutlinedTextField(
        value = pin,
        onValueChange = { pin = it },
        label = { Text("PIN") },
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
    )
    Button(onClick = { vm.verify(pin) }) { Text("Verify PIN") }
    Outcome(outcome)
}

@Composable
private fun ScenariosScreen(
    vm: ScenariosViewModel,
    initialCanary: String,
) {
    val outcomes by vm.outcomes.collectAsState()
    var canary by rememberSaveable { mutableStateOf(initialCanary) }
    Field("Canary (for the canary scenario)", canary) { canary = it }
    Scenario.entries.forEach { scenario ->
        Button(onClick = { vm.run(scenario, canary) }) { Text(scenario.name.lowercase()) }
        outcomes[scenario]?.let { Text(it) }
    }
}

@Composable
private fun Field(
    label: String,
    value: String,
    keyboard: KeyboardType = KeyboardType.Text,
    onChange: (String) -> Unit,
) = OutlinedTextField(
    value = value,
    onValueChange = onChange,
    label = { Text(label) },
    singleLine = true,
    keyboardOptions = KeyboardOptions(keyboardType = keyboard),
    modifier = Modifier.fillMaxWidth(),
)

@Composable
private fun Outcome(text: String?) {
    if (text != null) Text(text, style = MaterialTheme.typography.bodyLarge)
}

/** `125000` -> `1250.00`. Exact decimal, no float, no overflow. */
internal fun formatMinor(minor: Long): String = BigDecimal.valueOf(minor, 2).toPlainString()
