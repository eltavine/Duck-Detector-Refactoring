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
import com.eltavine.duckdetector.features.adbruntime.domain.AdbFindingKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbFindingSeverity
import com.eltavine.duckdetector.features.adbruntime.domain.AdbInitSocketDetailNote
import com.eltavine.duckdetector.features.adbruntime.domain.AdbInitSocketSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbJdwpSocketSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsDetailNote
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsServiceKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProbeState
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProtocolDetailNote
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProtocolEndpoint
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProtocolResponseKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProtocolSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeFinding
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeReport
import com.eltavine.duckdetector.features.adbruntime.domain.AdbSocketPresence
import com.eltavine.duckdetector.features.adbruntime.domain.AdbUnavailableNote
import com.eltavine.duckdetector.features.adbruntime.domain.AdbUsbDetailNote
import com.eltavine.duckdetector.features.adbruntime.domain.UsbRuntimeSnapshot
import com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeCardCopy
import com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeDetailRowCopy
import org.junit.Assert.assertTrue
import org.junit.Test

class AdbRuntimeCopyReachabilityTest {

    @Test
    fun `every declared copy key is reachable through typed mapper output`() {
        val reached = mutableSetOf<AdbRuntimeCopyKey>()
        reports().forEach { collectCard(it.cardCopy(), reached) }
        AdbFindingKind.entries.forEach { kind ->
            val endpoint = if (kind == AdbFindingKind.INIT_STOPPED_WITH_ADB_PROTOCOL) {
                AdbProtocolEndpoint(AdbMdnsServiceKind.LEGACY_TCP, "10.0.0.1", 5555, AdbProtocolResponseKind.CONNECT)
            } else {
                null
            }
            val finding = AdbRuntimeFinding(kind, AdbFindingSeverity.HIGH, endpoint)
            collectRow(AdbRuntimeSignalCopyMapper.mapFinding(finding), reached)
        }
        AdbProtocolEndpoint(
            AdbMdnsServiceKind.LEGACY_TCP,
            "10.0.0.1",
            5555,
            AdbProtocolResponseKind.CONNECT,
        ).let { endpoint ->
            AdbRuntimeSignalCopyMapper.mapFinding(
                AdbRuntimeFinding(AdbFindingKind.INIT_STOPPED_WITH_ADB_PROTOCOL, AdbFindingSeverity.HIGH, endpoint),
            ).let { collectRow(it, reached) }
        }
        AdbRuntimeSignalCopyMapper.mapFinding(
            AdbRuntimeFinding(AdbFindingKind.INIT_STOPPED_WITH_ADB_PROTOCOL, AdbFindingSeverity.HIGH),
        ).let { collectRow(it, reached) }
        val missing = AdbRuntimeCopyKey.entries.filterNot { it in reached }
        assertTrue("Unreachable keys: $missing", missing.isEmpty())
    }

    private fun reports(): List<AdbRuntimeReport> = buildList {
        add(loadingReport())
        add(failedReport(null))
        add(failedReport("raw failure"))
        add(adbReport(samples = listOf(adbSample())))
        add(adbReport(samples = listOf(stoppedSample())))
        add(adbReport(samples = listOf(cleanSample())))
        add(adbReport(samples = listOf(adbSample(initSocket = AdbInitSocketSnapshot(AdbProbeState.OBSERVED, AdbSocketPresence.PRESENT_DENIED)))))
        add(adbReport(samples = listOf(adbSample(usb = UsbRuntimeSnapshot(AdbProbeState.OBSERVED, connected = true, configured = false, functions = emptySet())))))
        add(adbReport(samples = emptyList(), probed = false))
        add(adbReport(samples = emptyList(), probed = true, unavailableReason = "raw unavailable"))

        val stopped = stoppedSample()
        val findingSample = adbSample(
            initAdbdState = "stopped",
            initSocket = AdbInitSocketSnapshot(AdbProbeState.OBSERVED, AdbSocketPresence.PRESENT),
            jdwpSocket = AdbJdwpSocketSnapshot(AdbProbeState.OBSERVED),
        )
        add(adbReport(samples = listOf(findingSample, findingSample)))
        add(adbReport(samples = listOf(fullSample()), mdnsSamples = listOf(fullMdns())))
        add(adbReport(samples = listOf(sampleWithRawUsb()), mdnsSamples = listOf(fullMdns())))
        add(adbReport(samples = listOf(sampleWithMissingValues())))

        for (serviceKind in AdbMdnsServiceKind.entries) {
            for (responseKind in AdbProtocolResponseKind.entries) {
                val mdns = AdbMdnsSnapshot(
                    state = AdbProbeState.OBSERVED,
                    serviceKind = serviceKind,
                    address = "10.0.0.8",
                    port = 37001,
                    protocol = AdbProtocolSnapshot(AdbProbeState.OBSERVED, responseKind),
                )
                add(adbReport(samples = listOf(stopped, stopped), mdnsSamples = listOf(mdns, mdns)))
                add(adbReport(samples = listOf(stopped), mdnsSamples = listOf(mdns)))
            }
        }
        val unconfirmedResponse = AdbMdnsSnapshot(
            state = AdbProbeState.OBSERVED,
            serviceKind = AdbMdnsServiceKind.TLS_CONNECT,
            address = "192.168.0.4",
            port = 37002,
            protocol = AdbProtocolSnapshot(AdbProbeState.OBSERVED),
        )
        add(adbReport(samples = listOf(stopped), mdnsSamples = listOf(unconfirmedResponse)))
        add(adbReport(samples = listOf(stopped), mdnsSamples = listOf(unconfirmedResponse.copy(serviceKind = null))))
        for (state in listOf(
            AdbProbeState.NOT_OBSERVED,
            AdbProbeState.PERMISSION_REQUIRED,
            AdbProbeState.NOT_PROBED,
            AdbProbeState.UNAVAILABLE,
        )) {
            val mdns = AdbMdnsSnapshot(
                state = state,
                protocol = AdbProtocolSnapshot(state, detail = if (state == AdbProbeState.PERMISSION_REQUIRED) "raw protocol" else null),
                detail = if (state == AdbProbeState.PERMISSION_REQUIRED) "raw mdns detail" else null,
            )
            add(adbReport(samples = listOf(stopped), mdnsSamples = listOf(mdns)))
        }
        add(
            adbReport(
                samples = emptyList(),
                probed = false,
                unavailableNote = AdbUnavailableNote.NO_OBSERVABLE_SOURCE,
            ),
        )
        AdbUsbDetailNote.entries.forEach { note ->
            add(
                adbReport(
                    samples = listOf(
                        adbSample(
                            usb = UsbRuntimeSnapshot(
                                state = AdbProbeState.UNAVAILABLE,
                                detailNote = note,
                            ),
                        ),
                    ),
                ),
            )
        }
        listOf(
            AdbInitSocketSnapshot(
                AdbProbeState.OBSERVED,
                AdbSocketPresence.PRESENT,
                detailNote = AdbInitSocketDetailNote.Present("/dev/socket/adbd", "raw evidence"),
            ),
            AdbInitSocketSnapshot(
                AdbProbeState.OBSERVED,
                AdbSocketPresence.PRESENT_DENIED,
                detailNote = AdbInitSocketDetailNote.PresentDenied("/dev/socket/adbd", "raw evidence"),
            ),
            AdbInitSocketSnapshot(
                AdbProbeState.NOT_OBSERVED,
                AdbSocketPresence.ABSENT,
                detailNote = AdbInitSocketDetailNote.Absent("raw evidence"),
            ),
            AdbInitSocketSnapshot(
                AdbProbeState.PERMISSION_REQUIRED,
                AdbSocketPresence.UNKNOWN,
                detailNote = AdbInitSocketDetailNote.DirectoryDenied("/dev/socket", "raw evidence"),
            ),
            AdbInitSocketSnapshot(
                AdbProbeState.UNAVAILABLE,
                AdbSocketPresence.UNKNOWN,
                detailNote = AdbInitSocketDetailNote.Unknown("raw evidence"),
            ),
        ).forEach { socket -> add(adbReport(samples = listOf(adbSample(initSocket = socket)))) }
        listOf<AdbMdnsDetailNote>(
            AdbMdnsDetailNote.PermissionRequirement,
            AdbMdnsDetailNote.NsdManagerUnavailable,
            AdbMdnsDetailNote.BrowseFailed("_adb._tcp", "raw browse failure"),
            AdbMdnsDetailNote.BrowseFailed("_adb._tcp", null),
            AdbMdnsDetailNote.DiscoveryStartFailed("_adb-tls-connect._tcp", 0),
            AdbMdnsDetailNote.ResolveFailed("_adb._tcp", 3, "raw resolve detail"),
            AdbMdnsDetailNote.ResolveFailed("_adb._tcp", null, "raw resolve failure"),
            AdbMdnsDetailNote.ResolveFailed("_adb._tcp", null, null),
            AdbMdnsDetailNote.NoLocalService("_adb._tcp"),
            AdbMdnsDetailNote.NoLocalService("_adb._tcp", "_adb-tls-connect._tcp"),
        ).forEach { note ->
            val state = if (note == AdbMdnsDetailNote.PermissionRequirement) {
                AdbProbeState.PERMISSION_REQUIRED
            } else {
                AdbProbeState.UNAVAILABLE
            }
            add(
                adbReport(
                    mdnsSamples = listOf(
                        AdbMdnsSnapshot(
                            state = state,
                            serviceKind = AdbMdnsServiceKind.LEGACY_TCP,
                            detailNote = note,
                        ),
                    ),
                ),
            )
        }
        AdbProtocolDetailNote.entries.forEach { note ->
            add(
                adbReport(
                    mdnsSamples = listOf(
                        AdbMdnsSnapshot(
                            state = AdbProbeState.OBSERVED,
                            serviceKind = AdbMdnsServiceKind.LEGACY_TCP,
                            address = "10.0.0.8",
                            port = 37001,
                            protocol = AdbProtocolSnapshot(
                                state = AdbProbeState.OBSERVED,
                                detail = "raw protocol evidence",
                                detailNote = note,
                            ),
                        ),
                    ),
                ),
            )
        }
    }

    private fun stoppedSample() = adbSample(
        initAdbdState = "stopped",
        sysUsbState = "none",
        usb = UsbRuntimeSnapshot(AdbProbeState.OBSERVED, connected = true, configured = false, functions = emptySet()),
        initSocket = AdbInitSocketSnapshot(AdbProbeState.NOT_OBSERVED, AdbSocketPresence.ABSENT),
        jdwpSocket = AdbJdwpSocketSnapshot(AdbProbeState.NOT_OBSERVED),
    )

    private fun cleanSample() = stoppedSample()

    private fun fullSample() = adbSample(
        usbDebuggingEnabled = true,
        wirelessDebuggingEnabled = true,
        debuggingFeaturesRestricted = false,
        testHarnessMode = "1",
        initAdbdState = "stopped",
        sysUsbState = "adb,ffs",
        usb = UsbRuntimeSnapshot(
            AdbProbeState.OBSERVED,
            connected = true,
            configured = false,
            functions = setOf("adb", "ffs"),
            detail = "raw usb detail",
        ),
        initSocket = AdbInitSocketSnapshot(AdbProbeState.OBSERVED, AdbSocketPresence.PRESENT, "raw init detail"),
        jdwpSocket = AdbJdwpSocketSnapshot(AdbProbeState.OBSERVED, "raw jdwp detail"),
    )

    private fun sampleWithRawUsb() = adbSample(
        usb = UsbRuntimeSnapshot(AdbProbeState.OBSERVED, connected = null, configured = null, functions = setOf("adb"), detail = "raw usb detail"),
    )

    private fun sampleWithMissingValues() = adbSample(
        usbDebuggingEnabled = null,
        wirelessDebuggingEnabled = null,
        debuggingFeaturesRestricted = null,
        testHarnessMode = null,
        initAdbdState = null,
        sysUsbState = null,
        usb = UsbRuntimeSnapshot(AdbProbeState.UNAVAILABLE),
        initSocket = AdbInitSocketSnapshot(AdbProbeState.UNAVAILABLE),
        jdwpSocket = AdbJdwpSocketSnapshot(AdbProbeState.UNAVAILABLE),
    )

    private fun fullMdns() = AdbMdnsSnapshot(
        state = AdbProbeState.OBSERVED,
        serviceKind = AdbMdnsServiceKind.TLS_CONNECT,
        address = "192.168.0.9",
        port = 37003,
        protocol = AdbProtocolSnapshot(AdbProbeState.OBSERVED, AdbProtocolResponseKind.START_TLS, "raw protocol detail"),
        detail = "raw mdns detail",
    )

    private fun collectCard(copy: AdbRuntimeCardCopy, sink: MutableSet<AdbRuntimeCopyKey>) {
        listOf(
            copy.title, copy.subtitle, copy.verdict, copy.summary,
            copy.inconsistenciesSectionTitle, copy.impactSectionTitle,
            copy.detectionMethodsSectionTitle, copy.scanSummarySectionTitle,
        ).forEach { collectText(it, sink) }
        copy.headerFacts.forEach {
            collectText(it.label, sink)
            collectText(it.value, sink)
        }
        copy.signalRows.forEach { collectRow(it, sink) }
        copy.scanRows.forEach { collectRow(it, sink) }
        copy.impactRows.forEach { collectRow(it, sink) }
        copy.methodRows.forEach { collectRow(it, sink) }
    }

    private fun collectRow(row: AdbRuntimeDetailRowCopy, sink: MutableSet<AdbRuntimeCopyKey>) {
        collectText(row.label, sink)
        collectText(row.value, sink)
        row.detail.forEach { collectText(it, sink) }
    }

    private fun collectText(text: UiText, sink: MutableSet<AdbRuntimeCopyKey>) {
        val key = when (text) {
            is UiText.Literal -> return
            is UiText.Message -> text.key
            is UiText.Plural -> text.key
        }
        sink += key as AdbRuntimeCopyKey
        val args = when (text) {
            is UiText.Message -> text.args
            is UiText.Plural -> text.args
            is UiText.Literal -> return
        }
        args.forEach { arg -> if (arg is TextArg.Nested) collectText(arg.text, sink) }
    }
}
