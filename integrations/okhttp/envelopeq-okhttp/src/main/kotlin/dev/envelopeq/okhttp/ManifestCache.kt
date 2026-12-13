package dev.envelopeq.okhttp

import java.io.IOException
import java.io.InterruptedIOException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException

/**
 * The verified manifest of one service, fetched when needed (2.3.3, 2.3.4, 2.6.2 rule 3).
 *
 * - [current] rechecks the cached manifest before every use (2.3.3 steps 6 and 7). An empty
 *   cache or a manifest that fails the recheck is fetched again; if that fails, the call fails
 *   (failing closed, 2.3.4).
 * - Inside the refresh margin ([refreshMargin]) and after [markStale] the cache fetches at most
 *   once every [REFETCH_INTERVAL_SECONDS]. If that fetch fails, the cached manifest is used
 *   while it passes the recheck: an unauthenticated error response never changes the key.
 * - One fetch at a time: concurrent callers wait for the fetch in flight and share its result.
 *   The lock is not held during the fetch.
 * - The state of a verified manifest is saved to [store] before the manifest is used.
 */
internal class ManifestCache(
    private val service: ByteArray,
    private val source: ManifestSource,
    private val verifier: ManifestVerifier,
    private val store: ManifestStore,
    private val clock: Clock,
) {
    private val lock = Any()
    private var cached: VerifiedManifest? = null
    private var inFlight: CompletableFuture<VerifiedManifest>? = null
    private var lastAttempt: Long? = null
    private var stale = false

    /** A verified manifest that passes the recheck now; throws if there is none. */
    fun current(): VerifiedManifest {
        val now = clock.now()
        val usable: VerifiedManifest?
        val flight: CompletableFuture<VerifiedManifest>
        var owner = false
        synchronized(lock) {
            usable = cached?.takeIf { passesRecheck(it, now) }
            if (usable != null && !wantsFetch(usable, now)) return usable
            flight = inFlight ?: CompletableFuture<VerifiedManifest>().also {
                inFlight = it
                owner = true
                lastAttempt = now
                stale = false
            }
        }
        if (owner) runFetch(flight)
        return await(flight, usable)
    }

    /** Server code E310 was seen: fetch again on a later call, at most once a minute (2.6.2). */
    fun markStale() {
        synchronized(lock) { stale = true }
    }

    private fun passesRecheck(
        manifest: VerifiedManifest,
        now: Long,
    ): Boolean =
        try {
            verifier.recheck(manifest, now)
            true
        } catch (_: EnvelopeIOException) {
            false
        }

    private fun wantsFetch(
        manifest: VerifiedManifest,
        now: Long,
    ): Boolean {
        val due = lastAttempt.let { it == null || now - it >= REFETCH_INTERVAL_SECONDS }
        val refresh = now >= manifest.expiresAt - refreshMargin(manifest.issuedAt, manifest.expiresAt)
        return due && (stale || refresh)
    }

    @Suppress("TooGenericExceptionCaught") // every failure must reach the waiting callers
    private fun runFetch(flight: CompletableFuture<VerifiedManifest>) {
        try {
            val manifest = fetchAndVerify()
            synchronized(lock) {
                cached = manifest
                inFlight = null
            }
            flight.complete(manifest)
        } catch (e: IOException) {
            fail(flight, e)
        } catch (e: RuntimeException) {
            // OkHttp hands only an IOException to Callback.onFailure; anything else would
            // crash its dispatcher thread.
            fail(flight, IOException("manifest cache failed", e))
        } catch (e: Throwable) {
            fail(flight, e)
        }
    }

    private fun fail(
        flight: CompletableFuture<VerifiedManifest>,
        failure: Throwable,
    ) {
        synchronized(lock) { inFlight = null }
        flight.completeExceptionally(failure)
    }

    private fun fetchAndVerify(): VerifiedManifest {
        val loaded =
            store.load(service)?.let { state ->
                if (verifier.isSignerConfigured(state)) {
                    state
                } else {
                    store.delete(service)
                    null
                }
            }
        // Defence in depth: a store that lost its state must not turn off the rollback check
        // (2.3.3 step 8) while this process still knows the last accepted manifest.
        val stored = loaded ?: synchronized(lock) { cached }?.state?.takeIf { verifier.isSignerConfigured(it) }
        val body = source.fetch()
        val manifest = verifier.verify(body, clock.now(), stored)
        store.save(service, manifest.state)
        return manifest
    }

    private fun await(
        flight: CompletableFuture<VerifiedManifest>,
        fallback: VerifiedManifest?,
    ): VerifiedManifest =
        try {
            flight.get()
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw InterruptedIOException("interrupted while waiting for the manifest").apply { initCause(e) }
        } catch (e: ExecutionException) {
            // The fetch may have taken long: recheck the fallback at the time it is used (2.3.4).
            if (fallback == null || !passesRecheck(fallback, clock.now())) throw (e.cause ?: e)
            fallback
        }
}
