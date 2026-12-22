package dev.envelopeq.okhttp

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.concurrent.ConcurrentHashMap

/**
 * Keeps the [ManifestState] of a service across restarts (spec 2.3.3: the client MUST keep the
 * stored manifest state wherever the platform has persistent storage).
 *
 * `service` is the configured service identifier, 1 to 255 bytes, compared byte-exact.
 */
public interface ManifestStore {
    /** The stored state of [service], or null if there is none. */
    @Throws(IOException::class)
    public fun load(service: ByteArray): ManifestState?

    /**
     * Stores [state] for [service], replacing any older state.
     *
     * An implementation must refuse, with an [IOException] and in one atomic step with the
     * write, a state that would roll back the stored one (2.3.3 step 8): a lower serial, compared
     * as unsigned, or an equal serial with another payload. Several clients may share one store.
     */
    @Throws(IOException::class)
    public fun save(
        service: ByteArray,
        state: ManifestState,
    )

    /**
     * Deletes the stored state of [service], if any, whatever it is. This is how an app recovers
     * from a corrupt state; the client itself uses [deleteIfUnchanged].
     */
    @Throws(IOException::class)
    public fun delete(service: ByteArray)

    /**
     * Deletes the stored state of [service] only if it still has the serial and the payload of
     * [expected], and does nothing otherwise.
     *
     * An implementation must compare and delete in one atomic step. The client uses this for the
     * state of a signer that is no longer configured (2.3.3), so that it cannot delete a newer
     * state that another client on the same store has just saved.
     */
    @Throws(IOException::class)
    public fun deleteIfUnchanged(
        service: ByteArray,
        expected: ManifestState,
    )
}

/**
 * A [ManifestStore] in memory. The state is lost on restart, so a client that uses it is open
 * to manifest rollback after each restart, within the manifest lifetime (2.3.3). Meant for tests
 * and for platforms without persistent storage.
 */
public class InMemoryManifestStore : ManifestStore {
    private val states = HashMap<String, ManifestState>()

    override fun load(service: ByteArray): ManifestState? = synchronized(states) { states[key(service)] }

    override fun save(
        service: ByteArray,
        state: ManifestState,
    ) {
        synchronized(states) {
            requireNoRollback(states[key(service)], state)
            states[key(service)] = state
        }
    }

    override fun delete(service: ByteArray) {
        synchronized(states) { states.remove(key(service)) }
    }

    override fun deleteIfUnchanged(
        service: ByteArray,
        expected: ManifestState,
    ) {
        synchronized(states) {
            if (sameState(states[key(service)], expected)) states.remove(key(service))
        }
    }

    private fun key(service: ByteArray): String = service.joinToString("") { "%02x".format(it) }
}

/** True if [stored] has the serial and the payload of [expected]. */
private fun sameState(
    stored: ManifestState?,
    expected: ManifestState,
): Boolean = stored != null && stored.serial == expected.serial && stored.payload.contentEquals(expected.payload)

/** Fails with E305 when [new] may not replace [stored] (2.3.3 step 8). */
private fun requireNoRollback(
    stored: ManifestState?,
    new: ManifestState,
) {
    if (stored == null) return
    val order = java.lang.Long.compareUnsigned(new.serial, stored.serial)
    if (order < 0 || (order == 0 && !new.payload.contentEquals(stored.payload))) {
        throw EnvelopeIOException("E305", "manifest would roll back the stored state")
    }
}

/**
 * A [ManifestStore] that keeps the state of one service in a file in [directory].
 *
 * The file has a fixed name, so its length does not depend on the service identifier. It holds
 * the service bytes and the state; [load] of another service returns null and [save] of another
 * service fails with [IllegalArgumentException]. Use one directory per service. Writes go to a
 * temporary file that is then renamed, so a crash leaves the old or the new state. A corrupt
 * file fails [load], [save] and [deleteIfUnchanged] (it is never read as "no state"); [delete] removes it.
 *
 * Instances on the same directory in one process share a lock and can be used together. Several
 * processes on one directory are not supported: they could roll back the state or corrupt the
 * file. An app with more than one process gives each its own directory.
 *
 * On Android, use a directory under `Context.getNoBackupFilesDir()` so the state is not
 * restored to another device.
 */
public class FileManifestStore(
    private val directory: File,
) : ManifestStore {
    private val file = File(directory, FILE_NAME)
    private val temp = File(directory, TEMP_NAME)

    /** The lock of this directory, the same for every instance and every path that leads to it. */
    private fun lock(): Any = LOCKS.computeIfAbsent(directory.canonicalPath) { Any() }

    override fun load(service: ByteArray): ManifestState? =
        synchronized(lock()) {
            val stored = read() ?: return null
            if (stored.first.contentEquals(service)) stored.second else null
        }

    override fun save(
        service: ByteArray,
        state: ManifestState,
    ) {
        require(service.size in 1..StateFile.MAX_SERVICE) { "service must be 1 to 255 bytes" }
        synchronized(lock()) {
            val stored = read()
            require(stored == null || stored.first.contentEquals(service)) {
                "this directory holds the state of another service"
            }
            requireNoRollback(stored?.second, state)
            directory.mkdirs()
            FileOutputStream(temp).use { out ->
                out.write(StateFile.encode(service, state))
                out.fd.sync()
            }
            Files.move(
                temp.toPath(),
                file.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING,
            )
            syncDirectory()
        }
    }

    /** Makes the rename durable, so a power loss cannot bring back an older state (2.3.3). */
    private fun syncDirectory() {
        try {
            FileChannel.open(directory.toPath(), StandardOpenOption.READ).use { it.force(true) }
        } catch (_: IOException) {
            // Some platforms cannot open or sync a directory; the rename is still atomic there.
        }
    }

    override fun delete(service: ByteArray) {
        synchronized(lock()) {
            // A corrupt file is deleted too: this is how an app recovers from one.
            val stored =
                try {
                    read() ?: return
                } catch (_: IOException) {
                    null
                }
            val ours = stored == null || stored.first.contentEquals(service)
            if (ours) deleteFile()
        }
    }

    override fun deleteIfUnchanged(
        service: ByteArray,
        expected: ManifestState,
    ) {
        synchronized(lock()) {
            val stored = read() ?: return
            if (stored.first.contentEquals(service) && sameState(stored.second, expected)) deleteFile()
        }
    }

    private fun deleteFile() {
        if (!file.delete() && file.exists()) throw IOException("cannot delete the manifest state file")
    }

    private fun read(): Pair<ByteArray, ManifestState>? {
        if (!file.exists()) return null
        if (file.length() > StateFile.MAX_SIZE) throw StateFile.corrupt()
        return try {
            StateFile.decode(file.readBytes())
        } catch (e: EOFException) {
            throw StateFile.corrupt().apply { initCause(e) }
        }
    }

    private companion object {
        /** One lock per canonical directory path, for the life of the process. */
        val LOCKS = ConcurrentHashMap<String, Any>()
        const val FILE_NAME = "envelopeq-manifest-state"
        const val TEMP_NAME = "envelopeq-manifest-state.tmp"
    }
}

/** The contents of the file of a [FileManifestStore]: the service bytes and the state. */
private object StateFile {
    const val MAX_SERVICE = 255
    const val MAX_SIZE = 1L + 1 + MAX_SERVICE + 8 + 8 + 4 + MAX_MANIFEST
    private const val FORMAT = 1

    fun decode(bytes: ByteArray): Pair<ByteArray, ManifestState> =
        DataInputStream(bytes.inputStream()).use { input ->
            ensure(input.readUnsignedByte() == FORMAT)
            val service = ByteArray(input.readUnsignedByte()).also { input.readFully(it) }
            ensure(service.isNotEmpty())
            val serial = input.readLong()
            val issuedAt = input.readLong()
            val length = input.readInt()
            ensure(length in 0..MAX_MANIFEST)
            val payload = ByteArray(length).also { input.readFully(it) }
            ensure(input.available() == 0)
            service to ManifestState(serial, issuedAt, payload)
        }

    private fun ensure(valid: Boolean) {
        if (!valid) throw corrupt()
    }

    fun encode(
        service: ByteArray,
        state: ManifestState,
    ): ByteArray {
        val payload = state.payload
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { out ->
            out.writeByte(FORMAT)
            out.writeByte(service.size)
            out.write(service)
            out.writeLong(state.serial)
            out.writeLong(state.issuedAt)
            out.writeInt(payload.size)
            out.write(payload)
        }
        return bytes.toByteArray()
    }

    fun corrupt() = IOException("manifest state file is corrupt")
}
