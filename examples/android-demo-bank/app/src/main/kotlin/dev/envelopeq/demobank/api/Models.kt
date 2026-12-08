package dev.envelopeq.demobank.api

import kotlinx.serialization.Serializable

/** One bank account. Money is an integer in minor units (cents), never a float. */
@Serializable
public data class Account(
    val id: String,
    val name: String,
    val balanceMinor: Long,
    val currency: String,
)

/** Body of `GET /accounts`. */
@Serializable
internal data class AccountsResponse(
    val accounts: List<Account>,
)

/** Body of `POST /payments`. [amountMinor] is in minor units. */
@Serializable
public data class PaymentRequest(
    val fromAccountId: String,
    val toIban: String,
    val amountMinor: Long,
    val currency: String,
    val reference: String,
)

/** Answer to `POST /payments`, for example `status = "accepted"`. */
@Serializable
public data class PaymentResponse(
    val paymentId: String,
    val status: String,
)

/** Body of `POST /pin/verify`. The PIN is synthetic demo data and is never logged. */
@Serializable
internal data class PinRequest(
    val pin: String,
) {
    override fun toString(): String = "PinRequest(pin=***)"
}

/** Answer to `POST /pin/verify`. */
@Serializable
internal data class PinResponse(
    val verified: Boolean,
)

/** JSON error body of a 4xx/5xx answer. Only [code] is kept. */
@Serializable
internal data class ErrorBody(
    val code: String? = null,
)
