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
import org.junit.Test

class AdbRuntimeMethodImpactCopyMapperTest {

    private val methodLabelKeys = listOf(
        AdbRuntimeCopyKey.ROW_SETTINGS_POLICY,
        AdbRuntimeCopyKey.ROW_INIT_SOCKET,
        AdbRuntimeCopyKey.ROW_JDWP_CONTROL_SOCKET,
        AdbRuntimeCopyKey.ROW_USB_RUNTIME,
        AdbRuntimeCopyKey.ROW_ADB_MDNS,
        AdbRuntimeCopyKey.ROW_ADB_PROTOCOL_VS_INIT,
    )

    @Test
    fun `loading methods are six pending placeholders`() {
        val copy = loadingReport().cardCopy()
        assertEquals(6, copy.methodRows.size)
        assertEquals(methodLabelKeys, copy.methodRows.map { it.label.messageKey() })
        copy.methodRows.forEach {
            assertMessage(it.value, AdbRuntimeCopyKey.VALUE_PENDING)
            assertStatus(it.status, DetectorStatus.info(InfoKind.SUPPORT))
            assertEquals(emptyList<UiText>(), it.detail)
        }
    }

    @Test
    fun `failed methods are six unavailable placeholders with error status`() {
        val copy = failedReport().cardCopy()
        assertEquals(methodLabelKeys, copy.methodRows.map { it.label.messageKey() })
        copy.methodRows.forEach {
            assertMessage(it.value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
            assertStatus(it.status, DetectorStatus.info(InfoKind.ERROR))
        }
    }

    @Test
    fun `ready without sample keeps unavailable methods and zero count protocol summary`() {
        val rows = adbReport(samples = emptyList(), probed = false).cardCopy().methodRows
        assertEquals(methodLabelKeys, rows.map { it.label.messageKey() })
        assertMessage(rows[0].value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertMessage(rows[0].detail.single(), AdbRuntimeCopyKey.DETAIL_METHOD_SETTINGS)
        assertMessage(rows[1].value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertMessage(rows[2].value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertMessage(rows[3].value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertEquals(rows[4], mdnsCopyRow(adbReport(samples = emptyList(), probed = false).latestMdns))
        assertMessage(rows[5].value, AdbRuntimeCopyKey.VALUE_NOT_ESTABLISHED)
        assertStatus(rows[5].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertEquals(
            UiText.Plural(
                AdbRuntimeCopyKey.METHOD_PROTOCOL_SUMMARY,
                0,
                listOf(
                    TextArg.Count(0),
                    TextArg.Count(0),
                    TextArg.Nested(UiText.Message(AdbRuntimeCopyKey.VALUE_NOT_PROBED_LOWER)),
                ),
            ),
            rows[5].detail.single(),
        )
    }

    @Test
    fun `ready with sample reuses typed socket usb and mdns rows`() {
        val sample = adbSample(
            initAdbdState = "stopped",
            initSocket = AdbInitSocketSnapshot(AdbProbeState.OBSERVED, AdbSocketPresence.PRESENT, "raw init"),
            jdwpSocket = AdbJdwpSocketSnapshot(AdbProbeState.NOT_OBSERVED, "raw jdwp"),
            usb = UsbRuntimeSnapshot(AdbProbeState.OBSERVED, true, true, setOf("adb"), "raw usb"),
        )
        val report = adbReport(samples = listOf(sample))
        val copy = report.cardCopy()
        val rows = copy.methodRows
        assertMessage(rows[0].value, AdbRuntimeCopyKey.VALUE_CONTEXT_COLLECTED)
        assertStatus(rows[0].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertMessage(rows[0].detail.single(), AdbRuntimeCopyKey.DETAIL_METHOD_SETTINGS)
        assertEquals(initSocketCopyRow(sample), rows[1])
        assertEquals(jdwpSocketCopyRow(sample.jdwpSocket), rows[2])
        assertEquals(usbRuntimeCopyRow(sample), rows[3])
        assertEquals(mdnsCopyRow(report.latestMdns), rows[4])
        assertMessage(rows[5].value, AdbRuntimeCopyKey.VALUE_NOT_ESTABLISHED)
        assertEquals(
            UiText.Plural(
                AdbRuntimeCopyKey.METHOD_PROTOCOL_SUMMARY,
                1,
                listOf(
                    TextArg.Count(1),
                    TextArg.Count(0),
                    TextArg.Nested(UiText.Message(AdbRuntimeCopyKey.VALUE_NOT_PROBED_LOWER)),
                ),
            ),
            rows[5].detail.single(),
        )
    }

    @Test
    fun `confirmed protocol without repeated passes stays not established`() {
        val mdns = mdns("192.168.1.8", AdbProtocolResponseKind.AUTH_TOKEN)
        val report = adbReport(samples = listOf(stoppedSample()), mdnsSamples = listOf(mdns))
        val row = report.cardCopy().methodRows.last()
        assertMessage(row.value, AdbRuntimeCopyKey.VALUE_NO_CONTRADICTION_ESTABLISHED)
        assertStatus(row.status, DetectorStatus.info(InfoKind.SUPPORT))
        assertEquals(
            UiText.Plural(
                AdbRuntimeCopyKey.METHOD_PROTOCOL_SUMMARY,
                1,
                listOf(
                    TextArg.Count(1),
                    TextArg.Count(1),
                    TextArg.Nested(UiText.Message(AdbRuntimeCopyKey.LABEL_RESPONSE_AUTH_TOKEN)),
                ),
            ),
            row.detail.single(),
        )
    }

    @Test
    fun `repeated confirmed protocol while stopped yields contradiction and danger`() {
        val mdns = mdns("192.168.1.8", AdbProtocolResponseKind.CONNECT)
        val report = adbReport(samples = listOf(stoppedSample(), stoppedSample()), mdnsSamples = listOf(mdns, mdns))
        val copy = report.cardCopy()
        val row = copy.methodRows.last()
        assertMessage(row.value, AdbRuntimeCopyKey.VALUE_PERSISTENT_CONTRADICTION)
        assertStatus(row.status, DetectorStatus.danger())
        val detail = row.detail.single()
        assertEquals(AdbRuntimeCopyKey.METHOD_PROTOCOL_SUMMARY, detail.pluralKey())
        assertEquals(2L, (detail as UiText.Plural).count)
        assertEquals(
            listOf(
                TextArg.Count(2),
                TextArg.Count(2),
                TextArg.Nested(UiText.Message(AdbRuntimeCopyKey.LABEL_RESPONSE_CONNECT)),
            ),
            detail.args,
        )
        val impact = copy.impactRows.single()
        assertMessage(impact.label, AdbRuntimeCopyKey.ROW_INTERPRETATION)
        assertEquals(
            UiText.Plural(AdbRuntimeCopyKey.VERDICT_CONTRADICTIONS, 1, listOf(TextArg.Count(1))),
            impact.value,
        )
        assertStatus(impact.status, DetectorStatus.danger())
    }

    @Test
    fun `unavailable protocol distinguishes error info kind`() {
        val mdns = AdbMdnsSnapshot(
            state = AdbProbeState.UNAVAILABLE,
            protocol = AdbProtocolSnapshot(AdbProbeState.UNAVAILABLE),
            detail = "raw mdns unavailable",
        )
        val report = adbReport(samples = listOf(stoppedSample()), mdnsSamples = listOf(mdns))
        val row = report.cardCopy().methodRows.last()
        assertMessage(row.value, AdbRuntimeCopyKey.VALUE_NOT_ESTABLISHED)
        assertStatus(row.status, DetectorStatus.info(InfoKind.ERROR))
        assertEquals(
            UiText.Plural(
                AdbRuntimeCopyKey.METHOD_PROTOCOL_SUMMARY,
                1,
                listOf(
                    TextArg.Count(1),
                    TextArg.Count(1),
                    TextArg.Nested(UiText.Message(AdbRuntimeCopyKey.VALUE_UNAVAILABLE_LOWER)),
                ),
            ),
            row.detail.single(),
        )
    }

    @Test
    fun `impact maps incomplete findings active and caution branches`() {
        val loading = loadingReport().cardCopy().impactRows.single()
        assertMessage(loading.label, AdbRuntimeCopyKey.ROW_INTERPRETATION)
        assertMessage(loading.value, AdbRuntimeCopyKey.VERDICT_SCANNING)
        assertStatus(loading.status, DetectorStatus.info(InfoKind.SUPPORT))
        assertMessage(loading.detail.single(), AdbRuntimeCopyKey.DETAIL_IMPACT_INCOMPLETE)

        val failed = failedReport(null).cardCopy().impactRows.single()
        assertMessage(failed.value, AdbRuntimeCopyKey.VERDICT_SCAN_FAILED)
        assertStatus(failed.status, DetectorStatus.info(InfoKind.ERROR))
        assertMessage(failed.detail.single(), AdbRuntimeCopyKey.DETAIL_IMPACT_INCOMPLETE)

        val mdns = mdns("10.0.0.9", AdbProtocolResponseKind.START_TLS)
        val findings = adbReport(samples = listOf(stoppedSample(), stoppedSample()), mdnsSamples = listOf(mdns, mdns))
            .cardCopy().impactRows.single()
        assertEquals(
            UiText.Plural(AdbRuntimeCopyKey.VERDICT_CONTRADICTIONS, 1, listOf(TextArg.Count(1))),
            findings.value,
        )
        assertStatus(findings.status, DetectorStatus.danger())
        assertMessage(findings.detail.single(), AdbRuntimeCopyKey.DETAIL_IMPACT_FINDINGS)

        val active = adbReport(samples = listOf(adbSample())).cardCopy().impactRows.single()
        assertMessage(active.value, AdbRuntimeCopyKey.VERDICT_ADB_ENABLED)
        assertStatus(active.status, DetectorStatus.warning())
        assertMessage(active.detail.single(), AdbRuntimeCopyKey.DETAIL_IMPACT_ACTIVE)

        val caution = adbReport(samples = listOf(cleanSample())).cardCopy().impactRows.single()
        assertMessage(caution.value, AdbRuntimeCopyKey.VERDICT_CONSISTENT)
        assertStatus(caution.status, DetectorStatus.allClear())
        assertMessage(caution.detail.single(), AdbRuntimeCopyKey.DETAIL_IMPACT_CAUTION)
    }

    private fun stoppedSample() = adbSample(
        initAdbdState = "stopped",
        sysUsbState = "none",
        usb = UsbRuntimeSnapshot(AdbProbeState.OBSERVED, connected = true, configured = false, functions = emptySet()),
        initSocket = AdbInitSocketSnapshot(AdbProbeState.NOT_OBSERVED, AdbSocketPresence.ABSENT),
        jdwpSocket = AdbJdwpSocketSnapshot(AdbProbeState.NOT_OBSERVED),
    )

    private fun cleanSample() = stoppedSample()

    private fun mdns(address: String, response: AdbProtocolResponseKind) = AdbMdnsSnapshot(
        state = AdbProbeState.OBSERVED,
        serviceKind = AdbMdnsServiceKind.TLS_CONNECT,
        address = address,
        port = 37000,
        protocol = AdbProtocolSnapshot(AdbProbeState.OBSERVED, response),
    )
}
