package dev.envelopeq.demobank.api

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import okhttp3.HttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException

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
    private val json = Json { ignoreUnknownKeys = true }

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
        withContext(io) {
            try {
                client.newCall(request).execute().use { response ->
                    val text = response.body?.string().orEmpty()
                    if (response.isSuccessful) {
                        parse(text, strategy)?.let { ApiResult.Success(map(it)) }
                            ?: ApiResult.MalformedResponse(response.code)
                    } else {
                        ApiResult.HttpError(response.code, parse(text, ErrorBody.serializer())?.code)
                    }
                }
            } catch (e: IOException) {
                ApiResult.NetworkError(e.javaClass.simpleName)
            }
        }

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

    private companion object {
        val JSON = "application/json; charset=utf-8".toMediaType()
    }
}
