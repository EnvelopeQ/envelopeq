package dev.envelopeq.okhttp

import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** A clock the test moves by hand. */
internal class FakeClock(
    start: Long = 1_000_000,
) : Clock {
    private val time = AtomicLong(start)

    override fun now(): Long = time.get()

    fun advance(seconds: Long) {
        time.addAndGet(seconds)
    }
}

/**
 * A verifier that accepts any body and records what it was given. Each verified manifest is
 * valid from `now` for [lifetime] seconds; `recheck` fails once `now` passes `expiresAt`. An
 * older serial than the stored one is E305, as in 2.3.3 step 8.
 */
internal class FakeVerifier(
    var lifetime: Long = 3_600,
) : ManifestVerifier {
    val verifyCalls = AtomicInteger()
    val recheckCalls = AtomicInteger()
    val storedSeen = mutableListOf<ManifestState?>()
    var failVerify: Boolean = false
    var isConfigured: (ManifestState) -> Boolean = { true }
    var recheckFailure: RuntimeException? = null

    /** The serial of a body; counts up by default. */
    var serialOf: (ByteArray) -> Long = { serial.incrementAndGet() }
    private val serial = AtomicLong()

    override fun verify(
        body: ByteArray,
        now: Long,
        stored: ManifestState?,
    ): VerifiedManifest {
        verifyCalls.incrementAndGet()
        synchronized(storedSeen) { storedSeen += stored }
        if (failVerify) throw EnvelopeIOException("E303", "manifest signature does not verify")
        val state = ManifestState(serialOf(body), now, body)
        if (stored != null && java.lang.Long.compareUnsigned(state.serial, stored.serial) < 0) {
            throw EnvelopeIOException("E305", "manifest is older than the accepted one")
        }
        return VerifiedManifest(state, now, now + lifetime)
    }

    override fun isSignerConfigured(stored: ManifestState): Boolean = isConfigured(stored)

    override fun recheck(
        manifest: VerifiedManifest,
        now: Long,
    ) {
        recheckCalls.incrementAndGet()
        recheckFailure?.let { throw it }
        if (now > manifest.expiresAt) throw EnvelopeIOException("E304", "manifest is not valid now")
    }
}

/** A manifest source that counts fetches and fails on request. */
internal class FakeSource(
    private val delayMillis: Long = 0,
    private val body: ByteArray = TEST_MANIFEST,
) : ManifestSource {
    val fetches = AtomicInteger()

    @Volatile
    var fail: Boolean = false

    /** Runs during each fetch, for example to move the clock while the fetch is in flight. */
    @Volatile
    var during: () -> Unit = {}

    override fun fetch(): ByteArray {
        fetches.incrementAndGet()
        if (delayMillis > 0) Thread.sleep(delayMillis)
        during()
        if (fail) throw IOException("test fetch failure")
        return body.copyOf()
    }

    companion object {
        /** A fixed test pattern, not a real manifest. */
        val TEST_MANIFEST: ByteArray = ByteArray(64) { 0x5A }
    }
}
