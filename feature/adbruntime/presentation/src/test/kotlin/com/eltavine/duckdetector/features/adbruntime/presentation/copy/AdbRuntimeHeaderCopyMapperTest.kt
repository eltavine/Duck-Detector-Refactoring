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

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbInitSocketSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbJdwpSocketSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProbeState
import com.eltavine.duckdetector.features.adbruntime.domain.AdbSocketPresence
import com.eltavine.duckdetector.features.adbruntime.domain.UsbRuntimeSnapshot
import com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeHeaderFact
import org.junit.Assert.assertEquals
import org.junit.Test

class AdbRuntimeHeaderCopyMapperTest {

    private val factOrder = listOf(
        AdbRuntimeHeaderFact.ADB,
        AdbRuntimeHeaderFact.CONTRADICTIONS,
        AdbRuntimeHeaderFact.USB,
        AdbRuntimeHeaderFact.NETWORK,
    )

    @Test
    fun `loading facts use pending values and report status`() {
        val facts = loadingReport().cardCopy().headerFacts
        assertEquals(factOrder, facts.map { it.fact })
        assertEquals(
            listOf(
                AdbRuntimeCopyKey.FACT_ADB,
                AdbRuntimeCopyKey.FACT_CONTRADICTIONS,
                AdbRuntimeCopyKey.FACT_USB,
                AdbRuntimeCopyKey.FACT_NETWORK,
            ),
            facts.map { it.label.messageKey() },
        )
        facts.forEach {
            assertMessage(it.value, AdbRuntimeCopyKey.VALUE_PENDING)
            assertStatus(it.status, DetectorStatus.info(InfoKind.SUPPORT))
        }
    }

    @Test
    fun `failed facts use unavailable values and error status`() {
        val facts = failedReport().cardCopy().headerFacts
        assertEquals(factOrder, facts.map { it.fact })
        facts.forEach {
            assertMessage(it.value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
            assertStatus(it.status, DetectorStatus.info(InfoKind.ERROR))
        }
    }

    @Test
    fun `ready active sample maps adb usb and network facts`() {
        val report = adbReport(samples = listOf(adbSample()))
        val facts = report.cardCopy().headerFacts
        assertEquals(factOrder, facts.map { it.fact })
        assertMessage(facts[0].value, AdbRuntimeCopyKey.VALUE_ACTIVE)
        assertStatus(facts[0].status, DetectorStatus.warning())
        assertLiteral(facts[1].value, "0")
        assertStatus(facts[1].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertLiteral(facts[2].value, "adb")
        assertStatus(facts[2].status, DetectorStatus.warning())
        assertMessage(facts[3].value, AdbRuntimeCopyKey.VALUE_NOT_PROBED)
        assertStatus(facts[3].status, DetectorStatus.info(InfoKind.SUPPORT))
    }

    @Test
    fun `ready clean sample uses not observed adb fact and all clear status`() {
        val sample = adbSample(
            initAdbdState = "stopped",
            sysUsbState = "none",
            usb = UsbRuntimeSnapshot(AdbProbeState.OBSERVED, connected = true, configured = false, functions = emptySet()),
            initSocket = AdbInitSocketSnapshot(AdbProbeState.OBSERVED, AdbSocketPresence.UNKNOWN),
            jdwpSocket = AdbJdwpSocketSnapshot(AdbProbeState.NOT_OBSERVED),
        )
        val facts = adbReport(samples = listOf(sample)).cardCopy().headerFacts
        assertMessage(facts[0].value, AdbRuntimeCopyKey.VALUE_NOT_OBSERVED)
        assertStatus(facts[0].status, DetectorStatus.allClear())
        assertLiteral(facts[1].value, "0")
        assertMessage(facts[2].value, AdbRuntimeCopyKey.VALUE_NO_FUNCTIONS)
        assertStatus(facts[2].status, DetectorStatus.allClear())
    }

    @Test
    fun `ready unprobed report shows unavailable probe facts`() {
        val report = adbReport(samples = emptyList(), probed = false)
        val facts = report.cardCopy().headerFacts
        assertMessage(facts[0].value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertStatus(facts[0].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertMessage(facts[1].value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertStatus(facts[1].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertMessage(facts[2].value, AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertStatus(facts[2].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertMessage(facts[3].value, AdbRuntimeCopyKey.VALUE_NOT_PROBED)
        assertStatus(facts[3].status, DetectorStatus.info(InfoKind.SUPPORT))
    }

    @Test
    fun `ready contradictions and network facts are derived from typed probe rows`() {
        val stopped = adbSample(
            initAdbdState = "stopped",
            initSocket = AdbInitSocketSnapshot(AdbProbeState.OBSERVED, AdbSocketPresence.PRESENT),
            jdwpSocket = AdbJdwpSocketSnapshot(AdbProbeState.OBSERVED),
        )
        val mdns = AdbMdnsSnapshot(
            state = AdbProbeState.OBSERVED,
            serviceKind = com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsServiceKind.TLS_CONNECT,
            address = "192.168.1.9",
            port = 37001,
        )
        val report = adbReport(samples = listOf(stopped, stopped), mdnsSamples = listOf(mdns))
        val facts = report.cardCopy().headerFacts
        assertMessage(facts[0].value, AdbRuntimeCopyKey.VALUE_ACTIVE)
        assertStatus(facts[0].status, DetectorStatus.danger())
        assertLiteral(facts[1].value, "2")
        assertStatus(facts[1].status, DetectorStatus.danger())
        val expectedUsb = usbRuntimeCopyRow(stopped)
        assertEquals(expectedUsb.value, facts[2].value)
        assertEquals(expectedUsb.status, facts[2].status)
        val expectedNetwork = mdnsCopyRow(mdns)
        assertEquals(expectedNetwork.value, facts[3].value)
        assertEquals(expectedNetwork.status, facts[3].status)
        assertMessage(facts[3].value, AdbRuntimeCopyKey.VALUE_LOCAL_WIRELESS_TLS)
        assertStatus(facts[3].status, DetectorStatus.warning())
    }
}
