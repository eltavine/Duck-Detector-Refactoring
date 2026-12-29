/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.memory.data.native

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.features.memory.domain.MemoryNativeCopyId
import com.eltavine.duckdetector.features.memory.domain.TextArg
import com.eltavine.duckdetector.features.memory.domain.UiText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class MemoryNativeCopyBridgeTest {

    private val bridge = MemoryNativeBridge()

    @Test
    fun `copy rows attach by finding index and keep canonical text intact`() {
        val snapshot = bridge.parse(
            listOf(
                "AVAILABLE=1",
                "FINDING=MAPS\tLEGACY\tExecutable mapping device differs\tHIGH\t/dev/block/dm-0 -> st_dev=1",
                "FINDING=MAPS\tLEGACY\tART ODEX coverage limited\tLOW\toptional",
                "FINDING_COPY=0\t${msg("legacy_map_exec_mapping_device_differs")}\t${msg("legacy_map_detail_exec_mapping_device_differs", lit("/dev/block/dm-0"))}",
                "FINDING_COPY=1\t${msg("legacy_map_odex_coverage_limited")}\t",
            ).joinToString("\n"),
        )

        val first = snapshot.findings[0]
        assertEquals("Executable mapping device differs", first.label)
        assertEquals("/dev/block/dm-0 -> st_dev=1", first.detail)
        val firstCopy = first.copy!!
        assertEquals(
            MemoryNativeCopyId.LEGACY_MAP_EXEC_MAPPING_DEVICE_DIFFERS,
            (firstCopy.label as DomainCopyText.Message).key,
        )
        val detail = firstCopy.detail as DomainCopyText.Message
        assertEquals(MemoryNativeCopyId.LEGACY_MAP_DETAIL_EXEC_MAPPING_DEVICE_DIFFERS, detail.key)
        assertEquals(listOf<TextArg>(DomainCopyArg.Literal("/dev/block/dm-0")), detail.args)

        val second = snapshot.findings[1]
        assertEquals("ART ODEX coverage limited", second.label)
        assertEquals(MemoryNativeCopyId.LEGACY_MAP_ODEX_COVERAGE_LIMITED, (second.copy!!.label as DomainCopyText.Message).key)
        assertNull(second.copy.detail)
    }

    @Test
    fun `legacy payloads and rows with invalid label wire keep literal fallback`() {
        val snapshot = bridge.parse(
            listOf(
                "AVAILABLE=1",
                "FINDING=MAPS\tLEGACY\tlegacy label\tLOW\tlegacy detail",
                "FINDING=MAPS\tLEGACY\tsecond label\tLOW\tsecond detail",
                "FINDING_COPY=1\tM:unknown_code:0\t${msg("legacy_map_cache_app")}",
            ).joinToString("\n"),
        )

        assertEquals(2, snapshot.findings.size)
        assertNull(snapshot.findings[0].copy)
        assertNull(snapshot.findings[1].copy)
        assertEquals("legacy label", snapshot.findings[0].label)
        assertEquals("second detail", snapshot.findings[1].detail)
    }

    @Test
    fun `valid label survives malformed detail wire and malformed rows are ignored`() {
        val snapshot = bridge.parse(
            listOf(
                "AVAILABLE=1",
                "FINDING=MAPS\tLEGACY\traw one\tLOW\traw detail one",
                "FINDING=MAPS\tLEGACY\traw two\tLOW\traw detail two",
                "FINDING_COPY=0\t${msg("legacy_map_cache_app")}\tnot-a-wire",
                "FINDING_COPY=1\t${msg("legacy_map_cache_zygote")}",
                "FINDING_COPY=x\t${msg("legacy_map_cache_app")}\t",
                "FINDING_COPY=9\t${msg("legacy_map_cache_app")}\t",
            ).joinToString("\n"),
        )

        val first = snapshot.findings[0].copy!!
        assertEquals(MemoryNativeCopyId.LEGACY_MAP_CACHE_APP, (first.label as DomainCopyText.Message).key)
        assertNull(first.detail)
        val second = snapshot.findings[1].copy!!
        assertEquals(MemoryNativeCopyId.LEGACY_MAP_CACHE_ZYGOTE, (second.label as DomainCopyText.Message).key)
        assertNull(second.detail)
        assertEquals("raw detail one", snapshot.findings[0].detail)
        assertEquals("raw one", snapshot.findings[0].label)
    }

    private fun hex(value: String): String =
        value.toByteArray(Charsets.UTF_8).joinToString("") { "%02x".format(it) }

    private fun lit(value: String): String = "L:" + hex(value)

    private fun msg(code: String, vararg args: String): String = buildString {
        append("M:").append(code).append(':').append(args.size)
        args.forEach { append(':').append(it) }
    }
}
