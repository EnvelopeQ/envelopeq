package dev.envelopeq.demobank.api

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import okhttp3.Call
import okhttp3.HttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.ResponseBody
import java.io.IOException

/** Largest response body [DemoApi] reads, in bytes. A larger body is not parsed. */
internal const val MAX_BODY_BYTES: Long = 64 * 1024

/**
 * Client for the demo bank API (accounts, payments, PIN check) over one [OkHttpClient].
 *
 * Every call goes through [client], so adding an interceptor to it (later the EnvelopeQ
 * one) changes the transport without changing this class. Nothing here logs bodies.
 *
 * ```
 * val api = DemoApi("http://10.0.2.2:8082/".toHttpUrl(), OkHttpClient())
 * when (val r = api.accounts()) { is ApiResult.Success -> show(r.value); else -> showError(r) }
 * ```
 */
public class DemoApi(
    private val baseUrl: HttpUrl,
    private val client: OkHttpClient,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    /** `GET /accounts`: the user's accounts. */
    public suspend fun accounts(): ApiResult<List<Account>> =
        call(get("accounts"), AccountsResponse.serializer()) { it.accounts }

    /** `POST /payments`: sends [payment]; success means the server accepted it. */
    public suspend fun pay(payment: PaymentRequest): ApiResult<PaymentResponse> {
        val body = json.encodeToString(PaymentRequest.serializer(), payment)
        return call(post("payments", body), PaymentResponse.serializer()) { it }
    }

    /** `POST /pin/verify`: true if [pin] is correct. A wrong PIN is a success with `false`. */
    public suspend fun verifyPin(pin: String): ApiResult<Boolean> {
        val body = json.encodeToString(PinRequest.serializer(), PinRequest(pin))
        return call(post("pin/verify", body), PinResponse.serializer()) { it.verified }
    }

    private fun url(path: String): HttpUrl = baseUrl.newBuilder().addPathSegments(path).build()

    private fun get(path: String): Request =
        Request
            .Builder()
            .url(url(path))
            .get()
            .build()

    private fun post(
        path: String,
        body: String,
    ): Request =
        Request
            .Builder()
            .url(url(path))
            .post(body.toRequestBody(JSON))
            .build()

    private suspend fun <B, T> call(
        request: Request,
        strategy: DeserializationStrategy<B>,
        map: (B) -> T,
    ): ApiResult<T> =
        coroutineScope {
            val call = client.newCall(request)
            // execute() blocks and does not see coroutine cancellation, so cancel the call itself.
            val cancelWithCaller =
                launch(start = CoroutineStart.UNDISPATCHED) {
                    try {
                        awaitCancellation()
                    } finally {
                        call.cancel()
                    }
                }
            try {
                withContext(io) { exchange(call, strategy, map) }
            } finally {
                cancelWithCaller.cancel()
            }
        }

    private fun <B, T> exchange(
        call: Call,
        strategy: DeserializationStrategy<B>,
        map: (B) -> T,
    ): ApiResult<T> =
        try {
            call.execute().use { response -> toResult(response, strategy, map) }
        } catch (e: IOException) {
            ApiResult.NetworkError(e.javaClass.simpleName)
        }

    private fun <B, T> toResult(
        response: Response,
        strategy: DeserializationStrategy<B>,
        map: (B) -> T,
    ): ApiResult<T> {
        val body = response.body
        val text = if (body == null) "" else body.readCapped()
        return when {
            text == null && response.isSuccessful -> ApiResult.MalformedResponse(response.code)
            text == null -> ApiResult.HttpError(response.code, null)
            response.isSuccessful ->
                parse(text, strategy)?.let { ApiResult.Success(map(it)) }
                    ?: ApiResult.MalformedResponse(response.code)
            else -> ApiResult.HttpError(response.code, errorCode(text))
        }
    }

    private companion object {
        val JSON = "application/json; charset=utf-8".toMediaType()
    }
}

private val json = Json { ignoreUnknownKeys = true }

private val ERROR_CODE = Regex("[A-Za-z0-9_]{1,64}")

/** The `code` of a JSON error body, kept only if it is a short identifier that is safe to show. */
private fun errorCode(text: String): String? =
    parse(text, ErrorBody.serializer())?.code?.takeIf { ERROR_CODE.matches(it) }

private fun <B> parse(
    text: String,
    strategy: DeserializationStrategy<B>,
): B? =
    try {
        json.decodeFromString(strategy, text)
    } catch (_: SerializationException) {
        null
    } catch (_: IllegalArgumentException) {
        null
    }

/** The body as text, or null if it is larger than [MAX_BODY_BYTES]. */
private fun ResponseBody.readCapped(): String? {
    val source = source()
    val tooLarge = contentLength() > MAX_BODY_BYTES || source.request(MAX_BODY_BYTES + 1)
    return if (tooLarge) null else source.buffer.readUtf8()
}
