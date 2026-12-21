/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.eltavine.duckdetector.core.native

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class NativeWitnessBridgeTest {

    private val unloaded = object : NativeLibraryHandle {
        override val isLoaded: Boolean = false
        override val loadFailureDetail: String = "unavailable on host JVM"
    }

    @Test
    fun `all bridge methods degrade safely when native library is not loaded`() {
        NativeWitnessBridge.beginEpoch(epochId = 1L, library = unloaded)
        assertEquals(0L, NativeWitnessBridge.sessionId(library = unloaded))
        assertNull(NativeWitnessBridge.signClaim(byteArrayOf(1, 2, 3), library = unloaded))
        assertEquals(
            NativeWitnessBridge.VERIFY_UNAVAILABLE,
            NativeWitnessBridge.verifyClaim(byteArrayOf(1), ByteArray(32), library = unloaded),
        )
        assertEquals(
            NativeWitnessBridge.RECONCILE_UNAVAILABLE,
            NativeWitnessBridge.reconcileClaim("opaque_key", 1L, 3, library = unloaded),
        )
        assertNull(NativeWitnessBridge.renderSealPixels(1L, 0, 0, 256, 36, library = unloaded))
        assertNull(NativeWitnessBridge.sealExportEnvelope(byteArrayOf(1), 1L, 0, 0, library = unloaded))
    }

    @Test
    fun `status and reconcile constants match frozen contract`() {
        assertEquals(-1, NativeWitnessBridge.VERIFY_UNAVAILABLE)
        assertEquals(0, NativeWitnessBridge.VERIFY_MISMATCH)
        assertEquals(1, NativeWitnessBridge.VERIFY_OK)
        assertEquals(0, NativeWitnessBridge.RECONCILE_OK)
        assertEquals(1 shl 0, NativeWitnessBridge.RECONCILE_DOWNGRADED)
        assertEquals(1 shl 1, NativeWitnessBridge.RECONCILE_SELF_TEXT_TAMPERED)
        assertEquals(1 shl 2, NativeWitnessBridge.RECONCILE_UNAVAILABLE)
    }
}
