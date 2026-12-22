package dev.envelopeq.okhttp

import okhttp3.CacheControl
import okhttp3.HttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import okio.Buffer
import java.io.IOException
import java.util.concurrent.TimeUnit

/**
 * Fetches the manifest of one service with a plain `GET` of the configured URL (2.3.1).
 *
 * [client] must not carry the EnvelopeQ interceptor, so the fetch is not sealed. The
 * `Content-Type` is not checked; the signatures decide (2.3.1). A body above [MAX_MANIFEST]
 * bytes is E301 before it is read whole (2.3.3 step 1). A non-2xx status or an I/O failure is
 * a plain [IOException] without a spec code.
 *
 * Every fetch goes to the server: an HTTP cache could return the old manifest after a key was
 * revoked. A fetch takes at most [maxCallMillis], so a slow server cannot hold up the callers
 * that wait for it.
 */
internal class ManifestFetcher(
    client: OkHttpClient,
    private val url: HttpUrl,
    maxCallMillis: Long = manifestCallTimeout(client),
) : ManifestSource {
    // No redirect from HTTPS to HTTP; the signatures decide integrity either way.
    private val client =
        client
            .newBuilder()
            .followSslRedirects(false)
            .cache(null)
            .callTimeout(maxCallMillis, TimeUnit.MILLISECONDS)
            .build()

    override fun fetch(): ByteArray {
        val request =
            Request
                .Builder()
                .url(url)
                .cacheControl(NO_CACHE)
                .get()
                .build()
        client.newCall(request).execute().use { response ->
            if (!response.isSuccessful) {
                throw IOException("manifest fetch failed with HTTP status ${response.code}")
            }
            // No body is an empty manifest, which the verifier rejects with E301.
            val body = response.body ?: return ByteArray(0)
            if (body.contentLength() > MAX_MANIFEST) throw tooLarge()
            val source = body.source()
            val buffer = Buffer()
            val limit = MAX_MANIFEST + 1L
            while (buffer.size < limit) {
                if (source.read(buffer, limit - buffer.size) == -1L) break
            }
            if (buffer.size > MAX_MANIFEST) throw tooLarge()
            return buffer.readByteArray()
        }
    }

    private fun tooLarge() = EnvelopeIOException("E301", "manifest is larger than MAX_MANIFEST")

    private companion object {
        /** For caches between the client and the server. */
        val NO_CACHE = CacheControl.Builder().noCache().build()
    }
}

/** The call timeout of [client] if it is set and shorter than [MAX_FETCH_MILLIS], else that limit. */
internal fun manifestCallTimeout(client: OkHttpClient): Long =
    client.callTimeoutMillis
        .toLong()
        .takeIf { it in 1..MAX_FETCH_MILLIS } ?: MAX_FETCH_MILLIS
