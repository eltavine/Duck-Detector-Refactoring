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

package com.eltavine.duckdetector.features.adbruntime.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.adbruntime.domain.AdbInitSocketDetailNote
import com.eltavine.duckdetector.features.adbruntime.domain.AdbInitSocketSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsDetailNote
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsServiceKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProbeState
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProtocolDetailNote
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProtocolSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbSocketPresence
import com.eltavine.duckdetector.features.adbruntime.domain.AdbUnavailableNote
import com.eltavine.duckdetector.features.adbruntime.domain.AdbUsbDetailNote
import com.eltavine.duckdetector.features.adbruntime.domain.UsbRuntimeSnapshot
import org.junit.Assert.assertEquals
import org.junit.Test

class AdbRuntimeDetailNoteCopyTest {

    @Test
    fun `usb notes map to typed copy and keep runtime parameters literal`() {
        val raw = "raw canonical USB explanation"
        for (note in AdbUsbDetailNote.entries) {
            val key = when (note) {
                AdbUsbDetailNote.BROADCAST_UNAVAILABLE -> AdbRuntimeCopyKey.DETAIL_USB_BROADCAST_UNAVAILABLE
                AdbUsbDetailNote.NO_STICKY_BROADCAST -> AdbRuntimeCopyKey.DETAIL_USB_NO_STICKY_BROADCAST
            }
            assertEquals(copyText(key), usbDetailNoteText(note))
            val row = usbRuntimeCopyRow(
                adbSample(
                    usb = UsbRuntimeSnapshot(
                        state = AdbProbeState.UNAVAILABLE,
                        connected = false,
                        configured = true,
                        detail = raw,
                        detailNote = note,
                    ),
                ),
            )
            assertMessage(row.value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
            assertEquals(
                listOf(
                    copyText(
                        AdbRuntimeCopyKey.DETAIL_USB_RUNTIME_WITH_RAW,
                        TextArg.Literal("false"),
                        TextArg.Literal("true"),
                        TextArg.Nested(copyText(key)),
                    ),
                ),
                row.detail,
            )
        }
    }

    @Test
    fun `init socket notes keep paths and evidence literal and precede raw fallback`() {
        val socket = "/dev/socket/adbd"
        val directory = "/dev/socket"
        val evidence = "listing=readable, socket=Permission denied, control=No such file or directory"
        val expected = listOf(
            AdbInitSocketDetailNote.Present(socket, evidence) to
                copyText(AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_PRESENT, TextArg.Literal(socket), TextArg.Literal(evidence)),
            AdbInitSocketDetailNote.PresentDenied(socket, evidence) to
                copyText(AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_PRESENT_DENIED, TextArg.Literal(socket), TextArg.Literal(evidence)),
            AdbInitSocketDetailNote.Absent(evidence) to
                copyText(AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_ABSENT, TextArg.Literal(evidence)),
            AdbInitSocketDetailNote.DirectoryDenied(directory, evidence) to
                copyText(AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_DIRECTORY_DENIED, TextArg.Literal(directory), TextArg.Literal(evidence)),
            AdbInitSocketDetailNote.Unknown(evidence) to
                copyText(AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_UNKNOWN, TextArg.Literal(evidence)),
        )
        expected.forEach { (note, text) -> assertEquals(text, initSocketDetailNoteText(note)) }

        val present = initSocketCopyRow(
            adbSample(
                initSocket = AdbInitSocketSnapshot(
                    AdbProbeState.OBSERVED,
                    AdbSocketPresence.PRESENT,
                    "raw canonical socket explanation",
                    detailNote = AdbInitSocketDetailNote.Present(socket, evidence),
                ),
            ),
        )
        assertEquals(listOf(expected.first().second), present.detail)
        val deniedStopped = initSocketCopyRow(
            adbSample(
                initAdbdState = "stopped",
                initSocket = AdbInitSocketSnapshot(
                    AdbProbeState.OBSERVED,
                    AdbSocketPresence.PRESENT_DENIED,
                    "raw canonical stopped explanation",
                    detailNote = AdbInitSocketDetailNote.PresentDenied(socket, evidence),
                ),
            ),
        )
        assertEquals(
            listOf(expected[1].second, copyText(AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_STOPPED)),
            deniedStopped.detail,
        )
    }

    @Test
    fun `mdns notes map every shape including error code and message precedence`() {
        val legacy = "_adb._tcp"
        val tls = "_adb-tls-connect._tcp"
        val expected = listOf(
            AdbMdnsDetailNote.PermissionRequirement to copyText(AdbRuntimeCopyKey.DETAIL_MDNS_PERMISSION),
            AdbMdnsDetailNote.NsdManagerUnavailable to copyText(AdbRuntimeCopyKey.DETAIL_MDNS_NSD_UNAVAILABLE),
            AdbMdnsDetailNote.BrowseFailed(legacy, "raw browse failure") to
                copyText(AdbRuntimeCopyKey.DETAIL_MDNS_BROWSE_FAILED, TextArg.Literal(legacy), TextArg.Literal("raw browse failure")),
            AdbMdnsDetailNote.BrowseFailed(legacy, null) to
                copyText(AdbRuntimeCopyKey.DETAIL_MDNS_BROWSE_FAILED_NO_REASON, TextArg.Literal(legacy)),
            AdbMdnsDetailNote.DiscoveryStartFailed(tls, 0) to
                copyText(AdbRuntimeCopyKey.DETAIL_MDNS_DISCOVERY_START_FAILED, TextArg.Literal(tls), TextArg.Literal("0")),
            AdbMdnsDetailNote.ResolveFailed(legacy, 3, "raw message") to
                copyText(AdbRuntimeCopyKey.DETAIL_MDNS_RESOLVE_FAILED_CODE, TextArg.Literal(legacy), TextArg.Literal("3")),
            AdbMdnsDetailNote.ResolveFailed(legacy, null, "raw resolve failure") to
                copyText(AdbRuntimeCopyKey.DETAIL_MDNS_RESOLVE_FAILED_MESSAGE, TextArg.Literal(legacy), TextArg.Literal("raw resolve failure")),
            AdbMdnsDetailNote.ResolveFailed(legacy, null, null) to
                copyText(AdbRuntimeCopyKey.DETAIL_MDNS_RESOLVE_FAILED_NO_REASON, TextArg.Literal(legacy)),
            AdbMdnsDetailNote.NoLocalService(legacy) to
                copyText(AdbRuntimeCopyKey.DETAIL_MDNS_NO_LOCAL_SINGLE, TextArg.Literal(legacy)),
            AdbMdnsDetailNote.NoLocalService(tls, legacy) to
                copyText(AdbRuntimeCopyKey.DETAIL_MDNS_NO_LOCAL_MULTIPLE, TextArg.Literal(tls), TextArg.Literal(legacy)),
        )
        expected.forEach { (note, text) -> assertEquals(text, mdnsDetailNoteText(note)) }

        val raw = "raw canonical discovery failure"
        val failure = mdnsCopyRow(
            AdbMdnsSnapshot(
                AdbProbeState.UNAVAILABLE,
                detail = raw,
                detailNote = AdbMdnsDetailNote.BrowseFailed(legacy, "raw browse failure"),
            ),
        )
        assertEquals(listOf(expected[2].second), failure.detail)
        val permission = mdnsCopyRow(
            AdbMdnsSnapshot(
                AdbProbeState.PERMISSION_REQUIRED,
                detail = raw,
                detailNote = AdbMdnsDetailNote.PermissionRequirement,
            ),
        )
        assertEquals(listOf(copyText(AdbRuntimeCopyKey.DETAIL_MDNS_PERMISSION)), permission.detail)
        val unobserved = mdnsCopyRow(
            AdbMdnsSnapshot(AdbProbeState.NOT_OBSERVED, detail = raw, detailNote = AdbMdnsDetailNote.NoLocalService(tls, legacy)),
        )
        assertEquals(listOf(expected.last().second), unobserved.detail)
    }

    @Test
    fun `protocol notes map exhaustively and nested raw detail keeps evidence literal`() {
        for (note in AdbProtocolDetailNote.entries) {
            val key = when (note) {
                AdbProtocolDetailNote.INVALID_ENDPOINT -> AdbRuntimeCopyKey.DETAIL_PROTOCOL_INVALID_ENDPOINT
                AdbProtocolDetailNote.TIMEOUT -> AdbRuntimeCopyKey.DETAIL_PROTOCOL_TIMEOUT
                AdbProtocolDetailNote.CLOSED_EARLY -> AdbRuntimeCopyKey.DETAIL_PROTOCOL_CLOSED_EARLY
                AdbProtocolDetailNote.INCOMPLETE_HANDSHAKE -> AdbRuntimeCopyKey.DETAIL_PROTOCOL_INCOMPLETE_HANDSHAKE
                AdbProtocolDetailNote.PROBE_UNAVAILABLE -> AdbRuntimeCopyKey.DETAIL_PROTOCOL_PROBE_UNAVAILABLE
                AdbProtocolDetailNote.INVALID_HEADER -> AdbRuntimeCopyKey.DETAIL_PROTOCOL_INVALID_HEADER
                AdbProtocolDetailNote.INVALID_CHECKSUM -> AdbRuntimeCopyKey.DETAIL_PROTOCOL_INVALID_CHECKSUM
                AdbProtocolDetailNote.AUTH_TOKEN_RESPONSE -> AdbRuntimeCopyKey.DETAIL_PROTOCOL_AUTH_TOKEN_RESPONSE
                AdbProtocolDetailNote.CONNECT_RESPONSE -> AdbRuntimeCopyKey.DETAIL_PROTOCOL_CONNECT_RESPONSE
                AdbProtocolDetailNote.START_TLS_RESPONSE -> AdbRuntimeCopyKey.DETAIL_PROTOCOL_START_TLS_RESPONSE
                AdbProtocolDetailNote.UNEXPECTED_PACKET -> AdbRuntimeCopyKey.DETAIL_PROTOCOL_UNEXPECTED_PACKET
            }
            assertEquals(copyText(key), protocolDetailNoteText(note))
        }

        val raw = "raw protocol bytes: 00 11 ff"
        fun mdnsWith(protocol: AdbProtocolSnapshot): AdbMdnsSnapshot = AdbMdnsSnapshot(
            state = AdbProbeState.OBSERVED,
            serviceKind = AdbMdnsServiceKind.LEGACY_TCP,
            address = "192.0.2.5",
            port = 5555,
            protocol = protocol,
        )
        val fallback = mdnsCopyRow(mdnsWith(AdbProtocolSnapshot(AdbProbeState.OBSERVED, detail = raw)))
        assertEquals(copyText(AdbRuntimeCopyKey.DETAIL_PROTOCOL_RAW, TextArg.Literal(raw)), fallback.detail.last())
        val typed = mdnsCopyRow(
            mdnsWith(
                AdbProtocolSnapshot(
                    AdbProbeState.OBSERVED,
                    detail = raw,
                    detailNote = AdbProtocolDetailNote.INVALID_CHECKSUM,
                ),
            ),
        )
        val expected = copyText(
            AdbRuntimeCopyKey.DETAIL_PROTOCOL_RAW,
            TextArg.Nested(protocolDetailNoteText(AdbProtocolDetailNote.INVALID_CHECKSUM)),
        )
        assertEquals(expected, typed.detail.last())
    }

    @Test
    fun `unobservable probe uses typed summary and scan detail while unprefixed evidence stays literal`() {
        val note = AdbUnavailableNote.NO_OBSERVABLE_SOURCE
        assertEquals(copyText(AdbRuntimeCopyKey.DETAIL_NO_OBSERVABLE_SOURCE), unavailableDetailNoteText(note))
        assertEquals(copyText(AdbRuntimeCopyKey.DETAIL_NO_OBSERVABLE_SOURCE), unavailableDetailText(note, "raw canonical reason"))
        val raw = "raw canonical reason preserved as evidence"
        val typed = adbReport(
            samples = emptyList(),
            probed = false,
            unavailableReason = raw,
            unavailableNote = note,
        ).cardCopy()
        assertEquals(copyText(AdbRuntimeCopyKey.DETAIL_NO_OBSERVABLE_SOURCE), typed.summary)
        assertEquals(
            listOf(copyText(AdbRuntimeCopyKey.DETAIL_NO_OBSERVABLE_SOURCE)),
            typed.scanRows.single { it.label == copyText(AdbRuntimeCopyKey.ROW_PROBE) }.detail,
        )

        val fallback = adbReport(samples = emptyList(), probed = false, unavailableReason = raw).cardCopy()
        assertEquals(UiText.Literal(raw), fallback.summary)
        assertEquals(UiText.Literal(raw), unavailableDetailText(null, raw))
        assertEquals(
            listOf(UiText.Literal(raw)),
            fallback.scanRows.single { it.label == copyText(AdbRuntimeCopyKey.ROW_PROBE) }.detail,
        )
    }
}
