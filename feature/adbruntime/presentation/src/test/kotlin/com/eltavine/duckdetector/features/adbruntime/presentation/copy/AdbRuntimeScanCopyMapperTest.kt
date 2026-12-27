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
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeStage
import com.eltavine.duckdetector.features.adbruntime.domain.AdbSocketPresence
import com.eltavine.duckdetector.features.adbruntime.domain.UsbRuntimeSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AdbRuntimeScanCopyMapperTest {

    @Test
    fun `loading and failed reports use one scan row with placeholders`() {
        val loading = loadingReport().cardCopy().scanRows.single()
        assertMessage(loading.label, AdbRuntimeCopyKey.ROW_SCAN)
        assertMessage(loading.value, AdbRuntimeCopyKey.VALUE_PENDING)
        assertStatus(loading.status, DetectorStatus.info(InfoKind.SUPPORT))
        assertTrue(loading.detail.isEmpty())

        val failed = adbReport(stage = AdbRuntimeStage.FAILED, samples = emptyList(), probed = false, errorMessage = "raw failure\n权限").cardCopy().scanRows.single()
        assertMessage(failed.label, AdbRuntimeCopyKey.ROW_SCAN)
        assertMessage(failed.value, AdbRuntimeCopyKey.VALUE_FAILED)
        assertStatus(failed.status, DetectorStatus.info(InfoKind.ERROR))
        assertEquals(listOf(UiText.Literal("raw failure\n权限")), failed.detail)

        val noMessage = failedReport(null).cardCopy().scanRows.single()
        assertMessage(noMessage.value, AdbRuntimeCopyKey.VALUE_FAILED)
        assertTrue(noMessage.detail.isEmpty())
    }

    @Test
    fun `ready report without samples shows probe and mdns rows only`() {
        val rows = adbReport(samples = emptyList(), unavailableReason = "raw binder unavailable").cardCopy().scanRows
        assertEquals(2, rows.size)
        assertMessage(rows[0].label, AdbRuntimeCopyKey.ROW_PROBE)
        assertMessage(rows[0].value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertStatus(rows[0].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertEquals(listOf(UiText.Literal("raw binder unavailable")), rows[0].detail)
        assertMessage(rows[1].label, AdbRuntimeCopyKey.ROW_ADB_MDNS)
        assertMessage(rows[1].value, AdbRuntimeCopyKey.VALUE_NOT_PROBED)
    }

    @Test
    fun `ready full sample maps all eleven rows labels values and statuses`() {
        val mdns = AdbMdnsSnapshot(
            state = AdbProbeState.OBSERVED,
            serviceKind = AdbMdnsServiceKind.LEGACY_TCP,
            address = "10.1.2.3",
            port = 5555,
            protocol = AdbProtocolSnapshot(AdbProbeState.OBSERVED, AdbProtocolResponseKind.AUTH_TOKEN, "raw proto reply"),
            detail = "raw discovery\nline",
        )
        val sample = adbSample(
            usbDebuggingEnabled = true,
            wirelessDebuggingEnabled = true,
            debuggingFeaturesRestricted = false,
            testHarnessMode = "1",
            initAdbdState = "stopped",
            sysUsbState = "adb,ffs",
            usb = UsbRuntimeSnapshot(
                state = AdbProbeState.OBSERVED,
                connected = true,
                configured = false,
                functions = setOf("adb", "ffs"),
                detail = "gadget detail",
            ),
            initSocket = AdbInitSocketSnapshot(AdbProbeState.OBSERVED, AdbSocketPresence.PRESENT, "raw init\nline"),
            jdwpSocket = AdbJdwpSocketSnapshot(AdbProbeState.OBSERVED, "raw jdwp"),
        )
        val report = adbReport(platformApiLevel = 34, samples = listOf(sample), mdnsSamples = listOf(mdns))
        val rows = report.cardCopy().scanRows
        assertEquals(
            listOf(
                AdbRuntimeCopyKey.ROW_PLATFORM_API,
                AdbRuntimeCopyKey.ROW_DEBUGGING_RESTRICTED,
                AdbRuntimeCopyKey.ROW_TEST_HARNESS_MODE,
                AdbRuntimeCopyKey.ROW_USB_DEBUGGING_SETTING,
                AdbRuntimeCopyKey.ROW_WIRELESS_DEBUGGING_SETTING,
                AdbRuntimeCopyKey.ROW_INIT_SVC_ADBD,
                AdbRuntimeCopyKey.ROW_INIT_SOCKET,
                AdbRuntimeCopyKey.ROW_JDWP_CONTROL_SOCKET,
                AdbRuntimeCopyKey.ROW_USB_RUNTIME,
                AdbRuntimeCopyKey.ROW_ADB_MDNS,
                AdbRuntimeCopyKey.ROW_SYS_USB_STATE,
            ),
            rows.map { it.label.messageKey() },
        )
        assertLiteral(rows[0].value, "34")
        assertStatus(rows[0].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertMessage(rows[1].value, AdbRuntimeCopyKey.VALUE_DISABLED)
        assertStatus(rows[1].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertLiteral(rows[2].value, "1")
        assertStatus(rows[2].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertMessage(rows[3].value, AdbRuntimeCopyKey.VALUE_ENABLED)
        assertStatus(rows[3].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertEquals(listOf(UiText.Message(AdbRuntimeCopyKey.DETAIL_SETTING_QUALIFIER)), rows[3].detail)
        assertMessage(rows[4].value, AdbRuntimeCopyKey.VALUE_ENABLED)
        assertStatus(rows[4].status, DetectorStatus.warning())
        assertTrue(rows[4].detail.isEmpty())
        assertLiteral(rows[5].value, "stopped")
        assertStatus(rows[5].status, DetectorStatus.allClear())
        assertMessage(rows[6].value, AdbRuntimeCopyKey.VALUE_PRESENT_INIT_STOPPED)
        assertStatus(rows[6].status, DetectorStatus.warning())
        assertEquals(
            listOf(UiText.Literal("raw init\nline"), UiText.Message(AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_STOPPED)),
            rows[6].detail,
        )
        assertMessage(rows[7].value, AdbRuntimeCopyKey.VALUE_PRESENT)
        assertStatus(rows[7].status, DetectorStatus.warning())
        assertEquals(listOf(UiText.Literal("raw jdwp")), rows[7].detail)
        assertLiteral(rows[8].value, "adb,ffs")
        assertStatus(rows[8].status, DetectorStatus.warning())
        assertEquals(
            listOf(
                UiText.Message(
                    AdbRuntimeCopyKey.DETAIL_USB_RUNTIME_WITH_RAW,
                    listOf(TextArg.Literal("true"), TextArg.Literal("false"), TextArg.Literal("gadget detail")),
                ),
            ),
            rows[8].detail,
        )
        assertMessage(rows[9].value, AdbRuntimeCopyKey.VALUE_LOCAL_LEGACY_TCP)
        assertStatus(rows[9].status, DetectorStatus.warning())
        assertEquals(
            listOf(
                UiText.Message(
                    AdbRuntimeCopyKey.DETAIL_MDNS_ENDPOINT,
                    listOf(TextArg.Literal("10.1.2.3:5555"), TextArg.Nested(UiText.Message(AdbRuntimeCopyKey.LABEL_RESPONSE_AUTH_TOKEN))),
                ),
                UiText.Literal("raw discovery\nline"),
                UiText.Message(AdbRuntimeCopyKey.DETAIL_PROTOCOL_RAW, listOf(TextArg.Literal("raw proto reply"))),
            ),
            rows[9].detail,
        )
        assertLiteral(rows[10].value, "adb,ffs")
        assertStatus(rows[10].status, DetectorStatus.warning())
    }

    @Test
    fun `settings are qualified only when restriction and test harness rules permit it`() {
        val restricted = adbSample(usbDebuggingEnabled = true, wirelessDebuggingEnabled = false, debuggingFeaturesRestricted = null)
        val restrictedRows = adbReport(samples = listOf(restricted)).cardCopy().scanRows
        assertMessage(restrictedRows[3].value, AdbRuntimeCopyKey.VALUE_ENABLED)
        assertStatus(restrictedRows[3].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertEquals(listOf(UiText.Message(AdbRuntimeCopyKey.DETAIL_SETTING_QUALIFIER)), restrictedRows[3].detail)
        assertMessage(restrictedRows[4].value, AdbRuntimeCopyKey.VALUE_DISABLED)
        assertStatus(restrictedRows[4].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertEquals(listOf(UiText.Message(AdbRuntimeCopyKey.DETAIL_SETTING_QUALIFIER)), restrictedRows[4].detail)

        val harnessOnApi32 = adbSample(
            usbDebuggingEnabled = true,
            wirelessDebuggingEnabled = false,
            debuggingFeaturesRestricted = false,
            testHarnessMode = "1",
        )
        val api32Rows = adbReport(platformApiLevel = 32, samples = listOf(harnessOnApi32)).cardCopy().scanRows
        assertStatus(api32Rows[3].status, DetectorStatus.warning())
        assertTrue(api32Rows[3].detail.isEmpty())
        assertMessage(api32Rows[4].value, AdbRuntimeCopyKey.VALUE_DISABLED)
        assertStatus(api32Rows[4].status, DetectorStatus.allClear())
    }

    @Test
    fun `missing and unavailable observations stay explicit`() {
        val sample = adbSample(
            usbDebuggingEnabled = null,
            wirelessDebuggingEnabled = null,
            debuggingFeaturesRestricted = false,
            testHarnessMode = null,
            initAdbdState = null,
            sysUsbState = null,
            usb = UsbRuntimeSnapshot(AdbProbeState.PERMISSION_REQUIRED),
            initSocket = AdbInitSocketSnapshot(AdbProbeState.UNAVAILABLE),
            jdwpSocket = AdbJdwpSocketSnapshot(AdbProbeState.PERMISSION_REQUIRED, "raw jdwp denied"),
        )
        val rows = adbReport(platformApiLevel = null, samples = listOf(sample)).cardCopy().scanRows
        assertMessage(rows[0].value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertMessage(rows[1].value, AdbRuntimeCopyKey.VALUE_DISABLED)
        assertStatus(rows[1].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertMessage(rows[2].value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertMessage(rows[3].value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertStatus(rows[3].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertMessage(rows[4].value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertMessage(rows[5].value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertStatus(rows[5].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertMessage(rows[6].value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertStatus(rows[6].status, DetectorStatus.info(InfoKind.ERROR))
        assertMessage(rows[7].value, AdbRuntimeCopyKey.VALUE_NOT_OBSERVABLE)
        assertStatus(rows[7].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertEquals(listOf(UiText.Literal("raw jdwp denied")), rows[7].detail)
        assertMessage(rows[8].value, AdbRuntimeCopyKey.VALUE_PERMISSION_REQUIRED)
        assertStatus(rows[8].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertEquals(
            listOf(
                UiText.Message(
                    AdbRuntimeCopyKey.DETAIL_USB_RUNTIME,
                    listOf(TextArg.Literal("?"), TextArg.Literal("?")),
                ),
            ),
            rows[8].detail,
        )
        assertMessage(rows[10].value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertStatus(rows[10].status, DetectorStatus.info(InfoKind.SUPPORT))
    }

    @Test
    fun `daemon and usb state statuses distinguish warning clean and support`() {
        val other = adbSample(initAdbdState = "other", sysUsbState = "mtp")
        val otherRows = adbReport(samples = listOf(other)).cardCopy().scanRows
        assertStatus(otherRows[5].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertStatus(otherRows[10].status, DetectorStatus.allClear())

        val running = adbReport(samples = listOf(adbSample(initAdbdState = "running", sysUsbState = "adb"))).cardCopy().scanRows
        assertStatus(running[5].status, DetectorStatus.warning())
        assertStatus(running[10].status, DetectorStatus.warning())
    }
}
