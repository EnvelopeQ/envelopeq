package dev.envelopeq

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.envelopeq_ffi.uniffiEnsureInitialized

@RunWith(AndroidJUnit4::class)
class NativeLibraryTest {
    /** Loads the library and runs UniFFI's contract version and checksum checks, which throw. */
    @Test
    fun nativeLibraryLoadsAndMatchesTheGeneratedCode() {
        uniffiEnsureInitialized()
    }
}
