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

package com.eltavine.duckdetector.features.playintegrityfix.data.native

import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixTraceLabel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PlayIntegrityFixNativeBridgeTest {

    private val bridge = PlayIntegrityFixNativeBridge()

    @Test
    fun `parse decodes native properties and runtime traces`() {
        val snapshot = bridge.parse(
            """
                AVAILABLE=1
                PROP=persist.sys.pihooks_FINGERPRINT|google/husky/husky:14/AP1A.240305.019/1234567:user/release-keys
                TRACE=WARNING	pixelprops runtime	pixelprops injected into current process\nmaps: /system/lib64/libpixelprops.so
                TRACE=DANGER	keystore deleted trace	keystore hook artifact (deleted)
            """.trimIndent(),
        )

        assertTrue(snapshot.available)
        assertEquals(
            "google/husky/husky:14/AP1A.240305.019/1234567:user/release-keys",
            snapshot.nativeProperties["persist.sys.pihooks_FINGERPRINT"],
        )
        assertEquals(2, snapshot.runtimeTraces.size)
        assertEquals("WARNING", snapshot.runtimeTraces[0].severity)
        assertTrue(snapshot.runtimeTraces[0].detail.contains('\n'))
        assertEquals("keystore deleted trace", snapshot.runtimeTraces[1].label)
    }

    @Test
    fun `parse falls back safely on blank raw data`() {
        val snapshot = bridge.parse("")

        assertFalse(snapshot.available)
        assertTrue(snapshot.nativeProperties.isEmpty())
        assertTrue(snapshot.runtimeTraces.isEmpty())
    }

    @Test
    fun `parse attaches typed label kinds to known native trace records`() {
        val snapshot = bridge.parse(
            """
                AVAILABLE=1
                TRACE_KIND=0	KEYSTORE_ASSOCIATED_PIF
                TRACE=DANGER	Keystore-associated PIF trace	7f00-7f10 r-xp /system/lib64/libkeystore.so\nmaps: /system/lib64/libpif.so
                TRACE=WARNING	Pixel props runtime trace	7f20-7f30 r-xp /system/lib64/libpixelprops.so
                TRACE=WARNING	PIF runtime trace	7f40-7f50 r-xp /data/local/tmp/libpihooks.so (deleted)
                TRACE_KIND=1	PIXEL_PROPS_RUNTIME
                TRACE_KIND=2	PIF_RUNTIME
            """.trimIndent(),
        )

        assertTrue(snapshot.available)
        assertEquals(
            listOf(
                "Keystore-associated PIF trace",
                "Pixel props runtime trace",
                "PIF runtime trace",
            ),
            snapshot.runtimeTraces.map { it.label },
        )
        assertEquals(
            listOf(
                PlayIntegrityFixTraceLabel.KEYSTORE_ASSOCIATED_PIF,
                PlayIntegrityFixTraceLabel.PIXEL_PROPS_RUNTIME,
                PlayIntegrityFixTraceLabel.PIF_RUNTIME,
            ),
            snapshot.runtimeTraces.map { it.labelKind },
        )
        assertEquals("DANGER", snapshot.runtimeTraces[0].severity)
        assertEquals(
            "7f00-7f10 r-xp /system/lib64/libkeystore.so\nmaps: /system/lib64/libpif.so",
            snapshot.runtimeTraces[0].detail,
        )
        assertEquals(
            "7f20-7f30 r-xp /system/lib64/libpixelprops.so",
            snapshot.runtimeTraces[1].detail,
        )
        assertEquals(
            "7f40-7f50 r-xp /data/local/tmp/libpihooks.so (deleted)",
            snapshot.runtimeTraces[2].detail,
        )
    }

    @Test
    fun `parse keeps legacy trace records without typed kinds`() {
        val snapshot = bridge.parse(
            """
                AVAILABLE=1
                TRACE=WARNING	Pixel props runtime trace	raw legacy record one
                TRACE=DANGER	Keystore-associated PIF trace	raw legacy record two
            """.trimIndent(),
        )

        assertEquals(2, snapshot.runtimeTraces.size)
        snapshot.runtimeTraces.forEach { trace -> assertNull(trace.labelKind) }
        assertEquals(
            listOf("Pixel props runtime trace", "Keystore-associated PIF trace"),
            snapshot.runtimeTraces.map { it.label },
        )
        assertEquals(
            listOf("raw legacy record one", "raw legacy record two"),
            snapshot.runtimeTraces.map { it.detail },
        )
    }

    @Test
    fun `parse applies known kinds per trace index without affecting raw neighbours`() {
        val snapshot = bridge.parse(
            """
                AVAILABLE=1
                TRACE=WARNING	Pixel props runtime trace	7f20-7f30 r-xp /system/lib64/libpixelprops.so
                TRACE=WARNING	Custom vendor trace	7f60-7f70 r-xp /vendor/lib64/libcustom.so
                TRACE=DANGER	Keystore-associated PIF trace	7f00-7f10 r-xp /system/lib64/libkeystore.so
                TRACE_KIND=0	PIXEL_PROPS_RUNTIME
                TRACE_KIND=1	FUTURE_LABEL
                TRACE_KIND=2	KEYSTORE_ASSOCIATED_PIF
            """.trimIndent(),
        )

        assertEquals(
            listOf("Pixel props runtime trace", "Custom vendor trace", "Keystore-associated PIF trace"),
            snapshot.runtimeTraces.map { it.label },
        )
        assertEquals(
            listOf(
                PlayIntegrityFixTraceLabel.PIXEL_PROPS_RUNTIME,
                null,
                PlayIntegrityFixTraceLabel.KEYSTORE_ASSOCIATED_PIF,
            ),
            snapshot.runtimeTraces.map { it.labelKind },
        )
        assertEquals(
            listOf(
                "7f20-7f30 r-xp /system/lib64/libpixelprops.so",
                "7f60-7f70 r-xp /vendor/lib64/libcustom.so",
                "7f00-7f10 r-xp /system/lib64/libkeystore.so",
            ),
            snapshot.runtimeTraces.map { it.detail },
        )
    }

    @Test
    fun `parse leaves unknown raw and misplaced trace kinds untyped`() {
        val snapshot = bridge.parse(
            """
                AVAILABLE=1
                TRACE=WARNING	Keystore-associated PIF trace	raw legacy record
                TRACE=WARNING	Vendor specific runtime trace	raw unknown record
                TRACE=WARNING	PIF runtime trace	raw record with misplaced kind
                TRACE=WARNING	Future trace	raw future record
                TRACE_KIND=0	RAW
                TRACE_KIND=1	UNRECOGNIZED_FUTURE_LABEL
                TRACE_KIND=9	PIF_RUNTIME
                TRACE_KIND=-1	PIXEL_PROPS_RUNTIME
                TRACE_KIND=2
                TRACE_KIND=abc	PIF_RUNTIME
                TRACE_KIND=3	RAW
            """.trimIndent(),
        )

        assertEquals(4, snapshot.runtimeTraces.size)
        snapshot.runtimeTraces.forEach { trace -> assertNull(trace.labelKind) }
        assertEquals(
            listOf(
                "Keystore-associated PIF trace",
                "Vendor specific runtime trace",
                "PIF runtime trace",
                "Future trace",
            ),
            snapshot.runtimeTraces.map { it.label },
        )
        assertEquals(
            listOf(
                "raw legacy record",
                "raw unknown record",
                "raw record with misplaced kind",
                "raw future record",
            ),
            snapshot.runtimeTraces.map { it.detail },
        )
    }
}
