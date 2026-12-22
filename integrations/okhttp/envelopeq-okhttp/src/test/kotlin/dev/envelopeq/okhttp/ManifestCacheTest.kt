package dev.envelopeq.okhttp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class ManifestCacheTest {
    private val service = "bank.example".toByteArray()
    private val clock = FakeClock()
    private val verifier = FakeVerifier(lifetime = 3_600)
    private val store = InMemoryManifestStore()

    private fun cache(source: ManifestSource) = ManifestCache(service, source, verifier, store, clock)

    private fun expectFailure(
        case: String,
        block: () -> Unit,
    ): IOException {
        try {
            block()
        } catch (e: IOException) {
            return e
        }
        fail("$case: did not fail")
        error("unreachable")
    }

    @Test
    fun firstUseFetchesVerifiesAndSavesBeforeReturning() {
        val source = FakeSource()
        val manifest = cache(source).current()
        assertEquals(1, source.fetches.get())
        assertEquals(1, verifier.verifyCalls.get())
        val saved = store.load(service)
        assertNotNull("saved before use", saved)
        assertEquals(manifest.state.serial, saved!!.serial)
    }

    @Test
    fun secondUseFetchesNothingAndRechecks() {
        val source = FakeSource()
        val cache = cache(source)
        val first = cache.current()
        val rechecks = verifier.recheckCalls.get()
        clock.advance(10)
        assertSame(first, cache.current())
        assertEquals(1, source.fetches.get())
        assertTrue("recheck before every use", verifier.recheckCalls.get() > rechecks)
    }

    @Test
    fun expiredManifestIsFetchedAgain() {
        val source = FakeSource()
        val cache = cache(source)
        val first = cache.current()
        clock.advance(3_601)
        val second = cache.current()
        assertEquals(2, source.fetches.get())
        assertTrue("a new manifest", first !== second)
    }

    @Test
    fun failingRefreshInsideTheMarginUsesTheCachedManifest() {
        val source = FakeSource()
        val cache = cache(source)
        val first = cache.current()
        // Margin for a 3 600 s lifetime is 360 s.
        clock.advance(3_600 - 300)
        source.fail = true
        assertSame(first, cache.current())
        assertEquals(2, source.fetches.get())
    }

    @Test
    fun failingFetchOutsideTheValidityFails() {
        val source = FakeSource()
        val cache = cache(source)
        cache.current()
        clock.advance(3_601)
        source.fail = true
        expectFailure("expired and fetch fails") { cache.current() }
    }

    @Test
    fun refreshInsideTheMarginIsTriedAtMostOnceAMinute() {
        val source = FakeSource()
        val cache = cache(source)
        cache.current()
        clock.advance(3_600 - 300)
        source.fail = true
        cache.current()
        clock.advance(30)
        cache.current()
        assertEquals("no second attempt within 60 s", 2, source.fetches.get())
        clock.advance(30)
        cache.current()
        assertEquals("again after 60 s", 3, source.fetches.get())
    }

    @Test
    fun refreshMarginIsTenPercentWithinOneMinuteAndOneHour() {
        assertEquals(360L, refreshMargin(0, 3_600))
        assertEquals(60L, refreshMargin(0, 100))
        assertEquals(3_600L, refreshMargin(0, 1_000_000))
    }

    @Test(timeout = 20_000)
    fun concurrentFirstUsesCauseOneFetch() {
        val source = FakeSource(delayMillis = 200)
        val cache = cache(source)
        val threads = 20
        val pool = Executors.newFixedThreadPool(threads)
        val start = CountDownLatch(1)
        val results =
            (1..threads).map {
                pool.submit<VerifiedManifest> {
                    start.await()
                    cache.current()
                }
            }
        start.countDown()
        val manifests = results.map { it.get(10, TimeUnit.SECONDS) }
        pool.shutdown()
        assertEquals(1, source.fetches.get())
        assertTrue("all use the same manifest", manifests.all { it === manifests[0] })
    }

    @Test
    fun storedStateIsPassedToVerifyAfterARestart() {
        cache(FakeSource()).current()
        val saved = store.load(service)
        clock.advance(3_601)
        cache(FakeSource()).current()
        assertNull("no stored state on the first fetch", verifier.storedSeen[0])
        assertEquals(saved!!.serial, verifier.storedSeen[1]!!.serial)
    }

    @Test
    fun stateOfARemovedSignerIsDeletedAndPassedAsAbsent() {
        cache(FakeSource()).current()
        verifier.isConfigured = { false }
        verifier.failVerify = true
        expectFailure("verify fails") { cache(FakeSource()).current() }
        assertNull("deleted", store.load(service))
        assertNull("passed as absent", verifier.storedSeen[1])
    }

    @Test
    fun verifierFailureIsThrownWithItsCode() {
        verifier.failVerify = true
        val e = expectFailure("verify fails") { cache(FakeSource()).current() }
        assertEquals("E303", (e as EnvelopeIOException).code)
        assertNull("nothing saved", store.load(service))
    }

    @Test
    fun staleMarkFetchesOnceAndAtMostOnceAMinute() {
        val source = FakeSource()
        val cache = cache(source)
        cache.current()
        clock.advance(100)
        cache.markStale()
        cache.current()
        assertEquals("fetched after E310", 2, source.fetches.get())
        cache.current()
        assertEquals("mark cleared", 2, source.fetches.get())
        clock.advance(10)
        cache.markStale()
        cache.current()
        assertEquals("second E310 within 60 s", 2, source.fetches.get())
        clock.advance(50)
        cache.current()
        assertEquals("after 60 s", 3, source.fetches.get())
    }

    @Test
    fun staleMarkWithAFailingFetchUsesTheCachedManifest() {
        val source = FakeSource()
        val cache = cache(source)
        val first = cache.current()
        clock.advance(100)
        cache.markStale()
        source.fail = true
        assertSame(first, cache.current())
        assertEquals(2, source.fetches.get())
    }

    @Test
    fun fallbackIsRecheckedAfterASlowFailingFetch() {
        val source = FakeSource()
        val cache = cache(source)
        cache.current()
        clock.advance(3_600 - 30)
        source.fail = true
        source.during = { clock.advance(90) }
        val e = expectFailure("cached manifest expired during the fetch") { cache.current() }
        assertTrue("the fetch failure, not the stale manifest", e !is EnvelopeIOException)
    }

    @Test
    fun cachedStateIsPassedWhenTheStoreHasNone() {
        val source = FakeSource()
        val cache = cache(source)
        val first = cache.current()
        store.delete(service)
        clock.advance(3_601)
        cache.current()
        assertEquals(first.state.serial, verifier.storedSeen[1]!!.serial)
    }

    @Test
    fun nonIOExceptionFromTheStoreIsThrownAsIOException() {
        val failing =
            object : ManifestStore by store {
                override fun save(
                    service: ByteArray,
                    state: ManifestState,
                ): Unit = throw IllegalArgumentException("test store failure")
            }
        try {
            ManifestCache(service, FakeSource(), verifier, failing, clock).current()
            fail("save failure did not fail the call")
        } catch (e: IOException) {
            assertTrue("cause kept", e.cause is IllegalArgumentException)
        }
    }

    @Test
    fun stateSavedByAnotherCacheDuringTheFetchIsNotRolledBack() {
        verifier.serialOf = { it[0].toLong() }
        val slow = FakeSource(body = byteArrayOf(5))
        slow.during = { cache(FakeSource(body = byteArrayOf(6))).current() }
        val e = expectFailure("older manifest after a newer one was accepted") { cache(slow).current() }
        assertEquals("E305", (e as EnvelopeIOException).code)
        assertEquals(6L, store.load(service)!!.serial)
    }

    @Test
    fun removedSignerCleanupKeepsAStateSavedByAnotherCache() {
        val removed = ManifestState(1, 1, byteArrayOf(1))
        store.save(service, removed)
        verifier.isConfigured = { it.serial != removed.serial }
        verifier.serialOf = { it[0].toLong() }
        // Another cache replaces the removed signer's state right after this one has loaded it.
        var first = true
        val shared =
            object : ManifestStore by store {
                override fun load(service: ByteArray): ManifestState? {
                    val loaded = store.load(service)
                    if (first) {
                        first = false
                        cache(FakeSource(body = byteArrayOf(6))).current()
                    }
                    return loaded
                }
            }
        val late = ManifestCache(service, FakeSource(body = byteArrayOf(5)), verifier, shared, clock)
        val e = expectFailure("older manifest after a newer one was accepted") { late.current() }
        assertEquals("E305", (e as EnvelopeIOException).code)
        assertEquals("the newer state is checked", 6L, verifier.storedSeen.last()!!.serial)
        assertEquals("the newer state is kept", 6L, store.load(service)!!.serial)
    }

    @Test
    fun newerCachedStateIsPassedWhenTheStoreReturnsAnOlderOne() {
        val old = ManifestState(1, 1, byteArrayOf(1))
        val outdated =
            object : ManifestStore by store {
                override fun load(service: ByteArray): ManifestState = old
            }
        // Above 2^63 as unsigned, so a signed comparison would pick the older state.
        verifier.serialOf = { Long.MIN_VALUE }
        val cache = ManifestCache(service, FakeSource(), verifier, outdated, clock)
        cache.current()
        clock.advance(3_601)
        cache.current()
        assertEquals(Long.MIN_VALUE, verifier.storedSeen[1]!!.serial)
    }

    @Test
    fun staleMarkFetchesAfterTheClockWasSetBack() {
        val source = FakeSource()
        val cache = cache(source)
        cache.current()
        clock.advance(-1_000)
        cache.markStale()
        cache.current()
        assertEquals("fetched although the clock is behind the last attempt", 2, source.fetches.get())
        cache.markStale()
        cache.current()
        assertEquals("the interval counts from the new attempt", 2, source.fetches.get())
    }

    @Test(timeout = 20_000)
    fun callersThatReadTheClockOutOfOrderCauseOneRefresh() {
        val source = FakeSource()
        var onNow: () -> Unit = {}
        val racing =
            Clock {
                val now = clock.now()
                onNow.also { onNow = {} }()
                now
            }
        val cache = ManifestCache(service, source, verifier, store, racing)
        val first = cache.current()
        clock.advance(3_600 - 300)
        source.fail = true
        // After this caller read the time, another one a second later tries to overtake it.
        val other = Thread { cache.current() }
        onNow = {
            clock.advance(1)
            other.start()
            other.join(500)
        }
        assertSame(first, cache.current())
        other.join()
        assertEquals("one refresh within 60 s", 2, source.fetches.get())
    }

    @Test
    fun runtimeExceptionFromTheRecheckIsThrownAsIOException() {
        val source = FakeSource()
        val cache = cache(source)
        cache.current()
        verifier.recheckFailure = IllegalStateException("test recheck failure")
        val e = expectFailure("recheck fails") { cache.current() }
        assertTrue("cause kept", e.cause is IllegalStateException)
        assertEquals("no fetch", 1, source.fetches.get())
    }

    @Test(timeout = 20_000)
    fun waitersGetTheFailureOfTheFetchInFlight() {
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val source = FakeSource()
        source.fail = true
        source.during = {
            started.countDown()
            release.await()
        }
        val cache = cache(source)
        val failures = ConcurrentLinkedQueue<IOException>()
        val threads =
            (1..4).map {
                Thread { failures += expectFailure("shared failure") { cache.current() } }.apply { start() }
            }
        started.await()
        // All but the owner of the fetch are parked on its result before it fails.
        while (threads.any { it.state != Thread.State.WAITING }) Thread.sleep(5)
        release.countDown()
        threads.forEach { it.join() }
        assertEquals("one fetch", 1, source.fetches.get())
        assertEquals("every caller failed", 4, failures.size)
        assertTrue("the same failure", failures.all { it === failures.first() })
    }

    @Test(timeout = 20_000)
    fun usableManifestIsReturnedAtOnceWhileARefreshIsInFlight() {
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val source = FakeSource()
        val cache = cache(source)
        val first = cache.current()
        clock.advance(3_600 - 300)
        source.during = {
            started.countDown()
            release.await()
        }
        val pool = Executors.newSingleThreadExecutor()
        val refresh = pool.submit<VerifiedManifest> { cache.current() }
        started.await()
        assertSame("not blocked by the refresh", first, cache.current())
        release.countDown()
        assertTrue("the refresh returns the new manifest", refresh.get(10, TimeUnit.SECONDS) !== first)
        pool.shutdown()
        assertEquals(2, source.fetches.get())
    }
}
