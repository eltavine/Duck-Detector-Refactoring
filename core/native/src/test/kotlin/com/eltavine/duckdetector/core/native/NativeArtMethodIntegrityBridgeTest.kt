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
import org.junit.Test

class NativeArtMethodIntegrityBridgeTest {

    @Test
    fun `anchor normal methods return distinct sentinel values`() {
        assertEquals(1, ArtMethodAnchor.anchorNormalA())
        assertEquals(2, ArtMethodAnchor.anchorNormalB())
    }

    @Test
    fun `audit downgrades safely to FLAG_UNAVAILABLE when native library is not loaded`() {
        val unloaded = object : NativeLibraryHandle {
            override val isLoaded: Boolean = false
            override val loadFailureDetail: String = "unavailable on host JVM"
        }

        val flags = NativeArtMethodIntegrityBridge.auditSelfArtMethods(library = unloaded)

        assertEquals(NativeArtMethodIntegrityBridge.FLAG_UNAVAILABLE, flags)
    }

    @Test
    fun `new integrity flags occupy distinct contract bit positions`() {
        assertEquals(1 shl 9, NativeArtMethodIntegrityBridge.FLAG_DECLARING_CLASS_MISMATCH)
        assertEquals(1 shl 10, NativeArtMethodIntegrityBridge.FLAG_CALIBRATION_TAMPERED)
        assertEquals(1 shl 11, NativeArtMethodIntegrityBridge.FLAG_WRITABLE_EXEC_MAPPING)
        assertEquals(1 shl 12, NativeArtMethodIntegrityBridge.FLAG_JIT_COMPILER_CONTRADICTION)
    }

    @Test
    fun `scoped audit downgrades safely and unpacks shared and target flags independently`() {
        val unloaded = object : NativeLibraryHandle {
            override val isLoaded: Boolean = false
            override val loadFailureDetail: String = "unavailable on host JVM"
        }
        assertEquals(
            NativeArtMethodIntegrityBridge.ScopedArtAuditFlags(
                NativeArtMethodIntegrityBridge.FLAG_UNAVAILABLE,
                NativeArtMethodIntegrityBridge.FLAG_UNAVAILABLE,
            ),
            NativeArtMethodIntegrityBridge.auditSelfArtMethodsScoped(library = unloaded),
        )
        val packed = (NativeArtMethodIntegrityBridge.FLAG_UNEXPECTED_NATIVE.toLong() shl 32) or
            NativeArtMethodIntegrityBridge.FLAG_CALIBRATION_TAMPERED.toLong()
        assertEquals(
            NativeArtMethodIntegrityBridge.ScopedArtAuditFlags(
                sharedFlags = NativeArtMethodIntegrityBridge.FLAG_CALIBRATION_TAMPERED,
                targetFlags = NativeArtMethodIntegrityBridge.FLAG_UNEXPECTED_NATIVE,
            ),
            NativeArtMethodIntegrityBridge.unpackScopedFlags(packed),
        )
    }
}
