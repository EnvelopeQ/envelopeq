package dev.envelopeq.okhttp

import okhttp3.OkHttpClient

/** Sets up an [OkHttpClient] whose requests are all sealed. */
internal object EnvelopeOkHttp {
    /**
     * Adds the sealing interceptor to [builder] and turns off what would send an envelope twice
     * or follow a redirect (1.4.4, 3.6.2).
     *
     * Interceptors added to [builder] before this call see the plaintext; interceptors added
     * after it see the envelope. [maxResponseSize] is the limit of 1.4.4 step 3 in bytes; it
     * cannot be turned off.
     */
    fun configure(
        builder: OkHttpClient.Builder,
        manifests: ManifestCache,
        codec: EnvelopeCodec,
        maxResponseSize: Long = DEFAULT_MAX_RESPONSE_SIZE,
    ): OkHttpClient.Builder {
        require(builder.interceptors().none { it is EnvelopeInterceptor }) {
            "the client is already configured"
        }
        return builder
            .addInterceptor(EnvelopeInterceptor(manifests, codec, maxResponseSize))
            .addNetworkInterceptor(SendOnceGuard())
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
    }
}
