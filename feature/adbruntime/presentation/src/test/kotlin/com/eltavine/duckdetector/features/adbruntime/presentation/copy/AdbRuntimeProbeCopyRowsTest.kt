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
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbInitSocketSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbJdwpSocketSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsServiceKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProbeState
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProtocolResponseKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProtocolSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbSocketPresence
import com.eltavine.duckdetector.features.adbruntime.domain.UsbRuntimeSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AdbRuntimeProbeCopyRowsTest {

    @Test
    fun `init socket distinguishes presence denial stopped lifecycle and raw detail`() {
        for (state in listOf(AdbProbeState.NOT_OBSERVED, AdbProbeState.PERMISSION_REQUIRED, AdbProbeState.NOT_PROBED, AdbProbeState.UNAVAILABLE)) {
            val row = initSocketCopyRow(adbSample(initSocket = AdbInitSocketSnapshot(state)))
            val expected = when (state) {
                AdbProbeState.NOT_OBSERVED -> AdbRuntimeCopyKey.VALUE_ABSENT
                AdbProbeState.PERMISSION_REQUIRED -> AdbRuntimeCopyKey.VALUE_PERMISSION_REQUIRED
                AdbProbeState.NOT_PROBED -> AdbRuntimeCopyKey.VALUE_NOT_PROBED
                else -> AdbRuntimeCopyKey.VALUE_UNAVAILABLE
            }
            assertMessage(row.value, expected)
        }
        val deniedStopped = initSocketCopyRow(
            adbSample(initAdbdState = "stopped", initSocket = AdbInitSocketSnapshot(AdbProbeState.OBSERVED, AdbSocketPresence.PRESENT_DENIED)),
        )
        assertMessage(deniedStopped.value, AdbRuntimeCopyKey.VALUE_PRESENT_INIT_STOPPED)
        assertStatus(deniedStopped.status, DetectorStatus.warning())
        assertEquals(listOf(UiText.Message(AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_STOPPED)), deniedStopped.detail)
        val deniedRunning = initSocketCopyRow(
            adbSample(initSocket = AdbInitSocketSnapshot(AdbProbeState.OBSERVED, AdbSocketPresence.PRESENT_DENIED)),
        )
        assertMessage(deniedRunning.value, AdbRuntimeCopyKey.VALUE_PRESENT_LABEL_DENIED)
        val stopped = initSocketCopyRow(
            adbSample(
                initAdbdState = "STOPPED",
                initSocket = AdbInitSocketSnapshot(AdbProbeState.OBSERVED, AdbSocketPresence.PRESENT, "  raw socket\nline  "),
            ),
        )
        assertMessage(stopped.value, AdbRuntimeCopyKey.VALUE_PRESENT_INIT_STOPPED)
        assertStatus(stopped.status, DetectorStatus.warning())
        assertEquals(
            listOf(UiText.Literal("  raw socket\nline  "), UiText.Message(AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_STOPPED)),
            stopped.detail,
        )
        val present = initSocketCopyRow(
            adbSample(initSocket = AdbInitSocketSnapshot(AdbProbeState.OBSERVED, AdbSocketPresence.PRESENT, " \t ")),
        )
        assertMessage(present.value, AdbRuntimeCopyKey.VALUE_PRESENT)
        assertTrue(present.detail.isEmpty())
        val absentUnstopped = initSocketCopyRow(adbSample(initSocket = AdbInitSocketSnapshot(AdbProbeState.NOT_OBSERVED, AdbSocketPresence.ABSENT)))
        assertMessage(absentUnstopped.value, AdbRuntimeCopyKey.VALUE_ABSENT)
        assertStatus(absentUnstopped.status, DetectorStatus.allClear())
    }

    @Test
    fun `jdwp socket keeps raw detail including empty and maps unobservable states`() {
        val observed = jdwpSocketCopyRow(AdbJdwpSocketSnapshot(AdbProbeState.OBSERVED, ""))
        assertMessage(observed.value, AdbRuntimeCopyKey.VALUE_PRESENT)
        assertStatus(observed.status, DetectorStatus.warning())
        assertEquals(listOf(UiText.Literal("")), observed.detail)
        val absent = jdwpSocketCopyRow(AdbJdwpSocketSnapshot(AdbProbeState.NOT_OBSERVED, "raw detail"))
        assertMessage(absent.value, AdbRuntimeCopyKey.VALUE_NOT_OBSERVED)
        assertStatus(absent.status, DetectorStatus.allClear())
        assertEquals(listOf(UiText.Literal("raw detail")), absent.detail)
        for (state in listOf(AdbProbeState.UNAVAILABLE, AdbProbeState.PERMISSION_REQUIRED, AdbProbeState.NOT_PROBED)) {
            val row = jdwpSocketCopyRow(AdbJdwpSocketSnapshot(state))
            assertMessage(row.value, AdbRuntimeCopyKey.VALUE_NOT_OBSERVABLE)
            assertStatus(row.status, DetectorStatus.info(InfoKind.SUPPORT))
            assertTrue(row.detail.isEmpty())
        }
    }

    @Test
    fun `usb runtime keeps function evidence and raw detail arguments`() {
        val noFunctions = usbRuntimeCopyRow(
            adbSample(usb = UsbRuntimeSnapshot(AdbProbeState.OBSERVED, connected = true, configured = false)),
        )
        assertMessage(noFunctions.value, AdbRuntimeCopyKey.VALUE_NO_FUNCTIONS)
        assertStatus(noFunctions.status, DetectorStatus.allClear())
        assertEquals(
            listOf(
                UiText.Message(
                    AdbRuntimeCopyKey.DETAIL_USB_RUNTIME,
                    listOf(TextArg.Literal("true"), TextArg.Literal("false")),
                ),
            ),
            noFunctions.detail,
        )
        val raw = "  gpu,mtp  "
        val withRaw = usbRuntimeCopyRow(
            adbSample(usb = UsbRuntimeSnapshot(AdbProbeState.NOT_OBSERVED, functions = setOf("ffs", "adb"), detail = raw)),
        )
        assertLiteral(withRaw.value, "ffs,adb")
        assertStatus(withRaw.status, DetectorStatus.warning())
        assertEquals(
            listOf(
                UiText.Message(
                    AdbRuntimeCopyKey.DETAIL_USB_RUNTIME_WITH_RAW,
                    listOf(TextArg.Literal("?"), TextArg.Literal("?"), TextArg.Literal(raw)),
                ),
            ),
            withRaw.detail,
        )
        for (state in listOf(AdbProbeState.PERMISSION_REQUIRED, AdbProbeState.NOT_PROBED, AdbProbeState.UNAVAILABLE)) {
            val row = usbRuntimeCopyRow(adbSample(usb = UsbRuntimeSnapshot(state)))
            val expected = when (state) {
                AdbProbeState.PERMISSION_REQUIRED -> AdbRuntimeCopyKey.VALUE_PERMISSION_REQUIRED
                AdbProbeState.NOT_PROBED -> AdbRuntimeCopyKey.VALUE_NOT_PROBED
                else -> AdbRuntimeCopyKey.VALUE_UNAVAILABLE
            }
            assertMessage(row.value, expected)
            val expectedStatus = if (state == AdbProbeState.UNAVAILABLE) DetectorStatus.info(InfoKind.ERROR) else DetectorStatus.info(InfoKind.SUPPORT)
            assertStatus(row.status, expectedStatus)
        }
    }

    @Test
    fun `mdns observed service kinds and unobserved states map explicitly`() {
        AdbMdnsServiceKind.entries.forEach { kind ->
            val observed = mdnsCopyRow(AdbMdnsSnapshot(AdbProbeState.OBSERVED, kind, port = 37000))
            val expected = if (kind == AdbMdnsServiceKind.TLS_CONNECT) AdbRuntimeCopyKey.VALUE_LOCAL_WIRELESS_TLS else AdbRuntimeCopyKey.VALUE_LOCAL_LEGACY_TCP
            assertMessage(observed.value, expected)
            assertStatus(observed.status, DetectorStatus.warning())
        }
        val unknownKind = mdnsCopyRow(AdbMdnsSnapshot(AdbProbeState.OBSERVED, null, port = 37000))
        assertMessage(unknownKind.value, AdbRuntimeCopyKey.VALUE_LOCAL_ADB_SERVICE)
        val noPort = mdnsCopyRow(AdbMdnsSnapshot(AdbProbeState.OBSERVED, null, address = "192.168.0.2"))
        assertMessage(noPort.value, AdbRuntimeCopyKey.VALUE_LOCAL_ADB_SERVICE)
        assertStatus(noPort.status, DetectorStatus.info(InfoKind.SUPPORT))
        assertTrue(noPort.detail.isEmpty())

        assertMessage(mdnsCopyRow(AdbMdnsSnapshot(AdbProbeState.NOT_OBSERVED)).value, AdbRuntimeCopyKey.VALUE_NOT_OBSERVED)
        assertMessage(mdnsCopyRow(AdbMdnsSnapshot(AdbProbeState.NOT_PROBED)).value, AdbRuntimeCopyKey.VALUE_NOT_PROBED)
        assertMessage(mdnsCopyRow(AdbMdnsSnapshot(AdbProbeState.UNAVAILABLE)).value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        val permission = AdbMdnsSnapshot(AdbProbeState.PERMISSION_REQUIRED, detail = "raw mdns error")
        val permissionRow = mdnsCopyRow(permission)
        assertMessage(permissionRow.value, AdbRuntimeCopyKey.VALUE_PERMISSION_REQUIRED)
        assertStatus(permissionRow.status, DetectorStatus.info(InfoKind.SUPPORT))
        assertEquals(
            listOf(UiText.Message(AdbRuntimeCopyKey.DETAIL_MDNS_PERMISSION), UiText.Literal("raw mdns error")),
            permissionRow.detail,
        )
    }

    @Test
    fun `mdns protocol labels cover every response and probe state while keeping raw lines`() {
        AdbProtocolResponseKind.entries.forEach { response ->
            val expected = expectedResponseKey(response)
            val label = protocolLabelText(AdbProtocolSnapshot(AdbProbeState.OBSERVED, response, " raw "))
            assertMessage(label, expected)
        }
        val expectedStates = listOf(
            AdbProbeState.OBSERVED to AdbRuntimeCopyKey.VALUE_CONFIRMED,
            AdbProbeState.NOT_OBSERVED to AdbRuntimeCopyKey.VALUE_NOT_CONFIRMED,
            AdbProbeState.UNAVAILABLE to AdbRuntimeCopyKey.VALUE_UNAVAILABLE_LOWER,
            AdbProbeState.PERMISSION_REQUIRED to AdbRuntimeCopyKey.VALUE_PERMISSION_REQUIRED_LOWER,
            AdbProbeState.NOT_PROBED to AdbRuntimeCopyKey.VALUE_NOT_PROBED_LOWER,
        )
        expectedStates.forEach { (state, key) ->
            assertMessage(protocolLabelText(AdbProtocolSnapshot(state)), key)
            val withResponse = protocolLabelText(AdbProtocolSnapshot(state, AdbProtocolResponseKind.CONNECT))
            if (state == AdbProbeState.OBSERVED) {
                assertMessage(withResponse, AdbRuntimeCopyKey.LABEL_RESPONSE_CONNECT)
            } else {
                assertMessage(withResponse, key)
            }
        }
        val mdns = AdbMdnsSnapshot(
            state = AdbProbeState.OBSERVED,
            serviceKind = AdbMdnsServiceKind.TLS_CONNECT,
            address = "fe80::1",
            port = 443,
            protocol = AdbProtocolSnapshot(AdbProbeState.OBSERVED, AdbProtocolResponseKind.START_TLS, "raw tls line"),
            detail = "raw mdns line",
        )
        val row = mdnsCopyRow(mdns)
        assertEquals(
            listOf(
                UiText.Message(
                    AdbRuntimeCopyKey.DETAIL_MDNS_ENDPOINT,
                    listOf(TextArg.Literal("fe80::1:443"), TextArg.Nested(UiText.Message(AdbRuntimeCopyKey.LABEL_RESPONSE_START_TLS))),
                ),
                UiText.Literal("raw mdns line"),
                UiText.Message(AdbRuntimeCopyKey.DETAIL_PROTOCOL_RAW, listOf(TextArg.Literal("raw tls line"))),
            ),
            row.detail,
        )
    }

    private fun expectedResponseKey(response: AdbProtocolResponseKind) = when (response) {
        AdbProtocolResponseKind.AUTH_TOKEN -> AdbRuntimeCopyKey.LABEL_RESPONSE_AUTH_TOKEN
        AdbProtocolResponseKind.CONNECT -> AdbRuntimeCopyKey.LABEL_RESPONSE_CONNECT
        AdbProtocolResponseKind.START_TLS -> AdbRuntimeCopyKey.LABEL_RESPONSE_START_TLS
    }
}
