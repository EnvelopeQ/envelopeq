package dev.envelopeq.okhttp

import okhttp3.Interceptor
import okhttp3.Response
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

/** Request tag of a sealed request: whether it has been sent. */
internal class SendOnce {
    private val sent = AtomicBoolean()

    /** True the first time only. */
    fun claim(): Boolean = sent.compareAndSet(false, true)
}

/**
 * A network interceptor that fails the second network attempt of a sealed request.
 *
 * A byte-identical resend is a replay (3.6.2), and a followed redirect sends the request without
 * an envelope or to another server (1.4.4). [EnvelopeOkHttp.configure] turns both off in the
 * client; the guard keeps them off when the app turns them on again later. OkHttp keeps the tags
 * of a request in the follow-up requests it makes from it.
 */
internal class SendOnceGuard : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        if (request.tag(SendOnce::class.java)?.claim() == false) {
            throw IOException("a sealed request is sent only once")
        }
        return chain.proceed(request)
    }
}
