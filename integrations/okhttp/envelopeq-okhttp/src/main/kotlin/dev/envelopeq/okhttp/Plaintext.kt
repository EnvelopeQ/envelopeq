package dev.envelopeq.okhttp

import okhttp3.RequestBody
import okio.Buffer
import okio.ForwardingSink
import okio.buffer
import java.io.IOException

/**
 * The whole body in an array that the caller overwrites after use (1.7 rule 1). Fails with E102
 * as soon as the body alone is larger than any envelope may be, so it is never held whole. Fails
 * too if the body does not write as many bytes as it declares: OkHttp checks that only for the
 * body it sends, which is the envelope.
 */
internal fun RequestBody.readPlaintext(): ByteArray {
    val declared = contentLength()
    val collected = Buffer()
    var refused: EnvelopeIOException? = null
    val limited =
        object : ForwardingSink(collected) {
            override fun write(
                source: Buffer,
                byteCount: Long,
            ) {
                if (collected.size + byteCount > MAX_ENVELOPE) {
                    throw EnvelopeIOException("E102", "the request is larger than the maximum envelope size")
                        .also { refused = it }
                }
                super.write(source, byteCount)
            }
        }
    val sink = limited.buffer()
    try {
        writeTo(sink)
        // Not `flush`, which fails if the body closed the sink itself; a second close does nothing.
        sink.close()
        // A body can swallow the failure, as PrintStream does; then only a part was collected.
        refused?.let { throw it }
        if (declared != -1L && declared != collected.size) {
            throw IOException("the request body does not match its content length")
        }
        return collected.takeAndClear()
    } finally {
        sink.buffer.overwrite()
        collected.overwrite()
    }
}

/** Takes all bytes and overwrites the memory they were in. */
internal fun Buffer.takeAndClear(): ByteArray {
    val bytes = ByteArray(size.toInt())
    var offset = 0
    readUnsafe().use { cursor ->
        while (cursor.next() != -1) {
            cursor.data!!.copyInto(bytes, offset, cursor.start, cursor.end)
            offset += cursor.end - cursor.start
        }
    }
    overwrite()
    return bytes
}

/**
 * Overwrites the contents and empties the buffer. okio returns its segments to a shared pool
 * without clearing them. Best effort: copies that okio made while the body was written are out
 * of reach.
 */
private fun Buffer.overwrite() {
    readAndWriteUnsafe().use { cursor ->
        while (cursor.next() != -1) cursor.data!!.fill(0, cursor.start, cursor.end)
    }
    clear()
}
