package dev.envelopeq.okhttp

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.util.concurrent.Executors

class FileManifestStoreTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val service = "bank.example".toByteArray()
    private val payload = ByteArray(300) { (it % 7).toByte() }

    private fun assertState(
        expected: ManifestState,
        actual: ManifestState?,
    ) {
        requireNotNull(actual)
        assertEquals(expected.serial, actual.serial)
        assertEquals(expected.issuedAt, actual.issuedAt)
        assertArrayEquals(expected.payload, actual.payload)
    }

    @Test
    fun roundTrip() {
        val dir = folder.newFolder()
        val state = ManifestState(-2, 1_700_000_000, payload)
        FileManifestStore(dir).save(service, state)
        assertState(state, FileManifestStore(dir).load(service))
    }

    @Test
    fun roundTripWithA255ByteServiceKeepsTheFixedFileName() {
        val dir = folder.newFolder()
        val longService = ByteArray(255) { 'a'.code.toByte() }
        val state = ManifestState(7, 1_700_000_000, payload)
        FileManifestStore(dir).save(longService, state)
        assertState(state, FileManifestStore(dir).load(longService))
        assertEquals(listOf("envelopeq-manifest-state"), dir.list()!!.toList())
    }

    @Test
    fun anotherServiceLoadsAbsentAndCannotBeSaved() {
        val dir = folder.newFolder()
        val store = FileManifestStore(dir)
        store.save(service, ManifestState(1, 1, payload))
        val other = "other.example".toByteArray()
        assertNull(store.load(other))
        try {
            store.save(other, ManifestState(1, 1, payload))
            fail("save of another service did not fail")
        } catch (_: IllegalArgumentException) {
            // expected
        }
        store.delete(other)
        assertEquals(1L, store.load(service)!!.serial)
    }

    @Test
    fun leftoverTempFileIsIgnored() {
        val dir = folder.newFolder()
        val state = ManifestState(3, 3, payload)
        FileManifestStore(dir).save(service, state)
        File(dir, "envelopeq-manifest-state.tmp").writeBytes(byteArrayOf(1, 2, 3))
        assertState(state, FileManifestStore(dir).load(service))
        val newer = ManifestState(4, 4, payload)
        FileManifestStore(dir).save(service, newer)
        assertState(newer, FileManifestStore(dir).load(service))
    }

    @Test
    fun deleteRemovesTheFile() {
        val dir = folder.newFolder()
        val store = FileManifestStore(dir)
        store.save(service, ManifestState(1, 1, payload))
        store.delete(service)
        assertFalse(File(dir, "envelopeq-manifest-state").exists())
        assertNull(store.load(service))
    }

    @Test
    fun corruptFileFailsInsteadOfLoadingAbsent() {
        val dir = folder.newFolder()
        File(dir, "envelopeq-manifest-state").writeBytes(byteArrayOf(1, 5, 1))
        try {
            FileManifestStore(dir).load(service)
            fail("corrupt file loaded")
        } catch (_: IOException) {
            // expected: failing closed, a corrupt state is not treated as no state
        }
    }

    @Test
    fun deleteRemovesACorruptFile() {
        val dir = folder.newFolder()
        File(dir, "envelopeq-manifest-state").writeBytes(byteArrayOf(1, 0))
        FileManifestStore(dir).delete(service)
        assertNull(FileManifestStore(dir).load(service))
    }

    @Test
    fun emptyServiceInTheFileIsCorrupt() {
        val dir = folder.newFolder()
        val bytes = byteArrayOf(1, 0) + ByteArray(20)
        File(dir, "envelopeq-manifest-state").writeBytes(bytes)
        try {
            FileManifestStore(dir).load(service)
            fail("empty service loaded")
        } catch (_: IOException) {
            // expected
        }
    }

    @Test
    fun oversizeFileIsCorrupt() {
        val dir = folder.newFolder()
        File(dir, "envelopeq-manifest-state").writeBytes(ByteArray(70_000) { 1 })
        try {
            FileManifestStore(dir).load(service)
            fail("oversize file loaded")
        } catch (_: IOException) {
            // expected
        }
    }

    @Test
    fun serialAbove2To63RoundTrips() {
        val dir = folder.newFolder()
        val state = ManifestState(Long.MIN_VALUE, 1, payload)
        FileManifestStore(dir).save(service, state)
        assertState(state, FileManifestStore(dir).load(service))
    }

    @Test
    fun emptyDirectoryLoadsAbsent() {
        assertNull(FileManifestStore(folder.newFolder()).load(service))
    }

    @Test
    fun inMemoryStoreRoundTripAndDelete() {
        val store = InMemoryManifestStore()
        val state = ManifestState(9, 9, payload)
        store.save(service, state)
        assertState(state, store.load(service.copyOf()))
        assertNull(store.load("other".toByteArray()))
        store.delete(service)
        assertNull(store.load(service))
    }

    private fun assertRefusesRollback(store: ManifestStore) {
        // Unsigned: -1 is the highest serial.
        val newest = ManifestState(-1, 5, payload)
        store.save(service, ManifestState(1, 1, payload))
        store.save(service, newest)
        store.save(service, newest)
        val refused =
            mapOf(
                "lower serial" to ManifestState(1, 9, payload),
                "equal serial, other payload" to ManifestState(-1, 9, byteArrayOf(1)),
            )
        for ((case, state) in refused) {
            val saved = runCatching { store.save(service, state) }
            assertEquals(case, "E305", (saved.exceptionOrNull() as? EnvelopeIOException)?.code)
            assertState(newest, store.load(service))
        }
        store.delete(service)
        store.save(service, ManifestState(1, 1, payload))
        assertEquals("accepted after delete", 1L, store.load(service)!!.serial)
    }

    @Test
    fun fileStoreRefusesRollback() = assertRefusesRollback(FileManifestStore(folder.newFolder()))

    @Test
    fun inMemoryStoreRefusesRollback() = assertRefusesRollback(InMemoryManifestStore())

    private fun assertDeletesOnlyTheExpectedState(store: ManifestStore) {
        val state = ManifestState(2, 2, payload)
        store.deleteIfUnchanged(service, state)
        assertNull("nothing stored", store.load(service))
        store.save(service, state)
        store.deleteIfUnchanged(service, ManifestState(1, 2, payload))
        assertState(state, store.load(service))
        store.deleteIfUnchanged(service, ManifestState(2, 2, byteArrayOf(1)))
        assertState(state, store.load(service))
        store.deleteIfUnchanged("other.example".toByteArray(), state)
        assertState(state, store.load(service))
        store.deleteIfUnchanged(service, ManifestState(2, 2, payload))
        assertNull("deleted", store.load(service))
    }

    @Test
    fun fileStoreDeletesOnlyTheExpectedState() =
        assertDeletesOnlyTheExpectedState(FileManifestStore(folder.newFolder()))

    @Test
    fun inMemoryStoreDeletesOnlyTheExpectedState() = assertDeletesOnlyTheExpectedState(InMemoryManifestStore())

    @Test
    fun conditionalDeleteOfACorruptFileFails() {
        val dir = folder.newFolder()
        val file = File(dir, "envelopeq-manifest-state").apply { writeBytes(byteArrayOf(1, 0)) }
        val state = ManifestState(1, 1, payload)
        val deleted = runCatching { FileManifestStore(dir).deleteIfUnchanged(service, state) }
        assertTrue("fails closed", deleted.exceptionOrNull() is IOException)
        assertTrue("the file is kept", file.exists())
    }

    @Test(timeout = 30_000)
    fun instancesOnOneDirectoryDoNotDisturbEachOther() {
        val dir = folder.newFolder()
        val state = ManifestState(1, 1, payload)
        val pool = Executors.newFixedThreadPool(4)
        val writers =
            (1..4).map { n ->
                // The same directory under different names.
                val path = if (n % 2 == 0) dir else File(dir, "../${dir.name}")
                pool.submit {
                    repeat(25) {
                        val store = FileManifestStore(path)
                        store.save(service, state)
                        assertState(state, store.load(service))
                    }
                }
            }
        writers.forEach { it.get() }
        pool.shutdown()
    }
}
