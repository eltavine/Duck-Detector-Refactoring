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

package com.eltavine.duckdetector.features.networkrisk.presentation

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkClientEvidence
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkClientInventory
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkObservation
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkRiskReport
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkRiskStage
import com.eltavine.duckdetector.features.networkrisk.domain.ObservationState
import com.eltavine.duckdetector.features.networkrisk.domain.ProbeFailure
import com.eltavine.duckdetector.features.networkrisk.domain.ProxyConfiguration
import com.eltavine.duckdetector.features.networkrisk.domain.ProxyKind
import com.eltavine.duckdetector.features.networkrisk.domain.ProxySourceCheck
import com.eltavine.duckdetector.features.networkrisk.domain.ProxySourceComparison
import com.eltavine.duckdetector.features.networkrisk.domain.SampleConsistency
import com.eltavine.duckdetector.features.networkrisk.domain.ClientIdentity
import com.eltavine.duckdetector.features.networkrisk.presentation.copy.NetworkRiskCopyKey
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskCardCopy
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskHeaderFact
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskHeaderFactCopy
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskSectionCopy
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskSectionKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

internal fun tMsg(key: CopyKey, vararg args: TextArg): UiText.Message = UiText.Message(key, args.toList())

internal fun tPlural(key: CopyKey, count: Long, vararg args: TextArg): UiText.Plural =
    UiText.Plural(key, count, args.toList())

internal fun tNested(text: UiText): TextArg.Nested = TextArg.Nested(text)

internal fun tRaw(value: String): TextArg.Literal = TextArg.Literal(value)

internal fun rawUi(value: String): UiText = UiText.Literal(value)

internal fun assertWarning(status: com.eltavine.duckdetector.core.evidence.DetectorStatus) {
    assertEquals(DetectionSeverity.WARNING, status.severity)
}

internal fun assertInfo(status: com.eltavine.duckdetector.core.evidence.DetectorStatus, kind: InfoKind) {
    assertEquals(DetectionSeverity.INFO, status.severity)
    assertEquals(kind, status.infoKind)
}

class NetworkRiskCardCopyMapperTest {
    private val mapper = NetworkRiskCardCopyMapper()

    private fun NetworkRiskCardCopy.header(fact: NetworkRiskHeaderFact): NetworkRiskHeaderFactCopy =
        headerFacts.first { it.fact == fact }

    private fun NetworkRiskCardCopy.section(kind: NetworkRiskSectionKind): NetworkRiskSectionCopy =
        sections.first { it.kind == kind }

    private fun observedWindow(report: NetworkRiskReport, configuration: ProxyConfiguration): NetworkRiskReport {
        val network = report.network ?: return report
        return report.copy(
            network = network.copy(
                snapshot = network.snapshot.copy(
                    defaultProxy = NetworkObservation.observed(configuration),
                ),
            ),
        )
    }

    @Test
    fun `loading report maps fixed title and unavailable facts without rows`() {
        val copy = mapper.map(NetworkRiskReport.loading())

        assertEquals(tMsg(NetworkRiskCopyKey.TITLE), copy.title)
        assertEquals(tMsg(NetworkRiskCopyKey.SUBTITLE), copy.subtitle)
        assertEquals(tMsg(NetworkRiskCopyKey.VERDICT_LOADING), copy.verdict)
        assertEquals(tMsg(NetworkRiskCopyKey.SUMMARY_LOADING), copy.summary)
        assertEquals(NetworkRiskHeaderFact.entries, copy.headerFacts.map { it.fact })
        assertEquals(
            listOf(
                NetworkRiskCopyKey.STATE_UNAVAILABLE,
                NetworkRiskCopyKey.STATE_UNAVAILABLE,
                NetworkRiskCopyKey.VALUE_UNKNOWN,
                NetworkRiskCopyKey.VALUE_DISABLED,
            ),
            copy.headerFacts.map { (it.value as UiText.Message).key },
        )
        assertTrue(copy.sections.isEmpty())
        val vpn = copy.header(NetworkRiskHeaderFact.VPN_TRANSPORT)
        assertEquals(tMsg(NetworkRiskCopyKey.FACT_VPN_TRANSPORT), vpn.label)
        assertEquals(tMsg(NetworkRiskCopyKey.FACT_VPN_TRANSPORT_DETAIL), vpn.detail)
        assertInfo(vpn.status, InfoKind.SUPPORT)
    }

    @Test
    fun `failed report keeps raw error as literal and null error uses fixed copy`() {
        val rawError = mapper.map(NetworkRiskReport.failed("Permission denied reading /proc/net 403"))
        assertEquals(tMsg(NetworkRiskCopyKey.VERDICT_FAILED), rawError.verdict)
        assertEquals(UiText.Literal("Permission denied reading /proc/net 403"), rawError.summary)
        assertTrue(rawError.sections.isEmpty())

        val fixed = mapper.map(NetworkRiskReport(NetworkRiskStage.FAILED))
        assertEquals(tMsg(NetworkRiskCopyKey.VERDICT_FAILED), fixed.verdict)
        assertEquals(tMsg(NetworkRiskCopyKey.SUMMARY_FAILED), fixed.summary)
        assertEquals(SampleConsistency.REPEATED, SampleConsistency.REPEATED)
    }

    @Test
    fun `plain ready report maps collected verdict all section titles and header facts`() {
        val copy = mapper.map(plainReport())

        assertEquals(tMsg(NetworkRiskCopyKey.VERDICT_COLLECTED), copy.verdict)
        assertEquals(tMsg(NetworkRiskCopyKey.SUMMARY_READY), copy.summary)
        assertEquals(
            listOf(
                NetworkRiskSectionKind.NETWORKS,
                NetworkRiskSectionKind.PROXY,
                NetworkRiskSectionKind.CLIENTS,
                NetworkRiskSectionKind.MODULES,
                NetworkRiskSectionKind.SCAN,
            ),
            copy.sections.map { it.kind },
        )
        NetworkRiskSectionKind.entries.forEach { kind ->
            assertEquals(tMsg(kind.titleKey), copy.section(kind).title)
        }

        val vpn = copy.header(NetworkRiskHeaderFact.VPN_TRANSPORT)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_NOT_OBSERVED), vpn.value)
        assertEquals(tMsg(NetworkRiskCopyKey.FACT_VPN_TRANSPORT_DETAIL), vpn.detail)
        assertInfo(vpn.status, InfoKind.SUPPORT)
        val http = copy.header(NetworkRiskHeaderFact.HTTP_PROXY)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_NOT_OBSERVED), http.value)
        assertEquals(tMsg(NetworkRiskCopyKey.FACT_HTTP_PROXY_DETAIL), http.detail)
        assertInfo(http.status, InfoKind.SUPPORT)
        val clients = copy.header(NetworkRiskHeaderFact.CLIENT_PACKAGES)
        assertEquals(
            tPlural(NetworkRiskCopyKey.CLIENT_PACKAGE_MATCH_COUNT, 0, TextArg.Count(0)),
            clients.value,
        )
        assertEquals(tMsg(NetworkRiskCopyKey.FACT_CLIENT_PACKAGES_DETAIL), clients.detail)
        assertInfo(clients.status, InfoKind.SUPPORT)
        val active = copy.header(NetworkRiskHeaderFact.ACTIVE_TESTS)
        assertEquals(tMsg(NetworkRiskCopyKey.VALUE_DISABLED), active.value)
        assertEquals(tMsg(NetworkRiskCopyKey.FACT_ACTIVE_TESTS_DETAIL), active.detail)
        assertInfo(active.status, InfoKind.SUPPORT)
    }

    @Test
    fun `rich ready report reports observed headers and evidence warnings`() {
        val copy = mapper.map(richReport())

        assertEquals(tMsg(NetworkRiskCopyKey.VERDICT_WARNING_INCOMPLETE), copy.verdict)
        assertEquals(tMsg(NetworkRiskCopyKey.SUMMARY_READY_INCOMPLETE), copy.summary)
        val vpn = copy.header(NetworkRiskHeaderFact.VPN_TRANSPORT)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_OBSERVED), vpn.value)
        assertWarning(vpn.status)
        val http = copy.header(NetworkRiskHeaderFact.HTTP_PROXY)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_OBSERVED), http.value)
        assertWarning(http.status)
        val clients = copy.header(NetworkRiskHeaderFact.CLIENT_PACKAGES)
        assertEquals(
            tPlural(NetworkRiskCopyKey.CLIENT_PACKAGE_MATCH_COUNT, 1, TextArg.Count(1)),
            clients.value,
        )
        assertWarning(clients.status)
        assertInfo(copy.header(NetworkRiskHeaderFact.ACTIVE_TESTS).status, InfoKind.SUPPORT)
    }

    @Test
    fun `verdict precedence covers warning incomplete changed and collected`() {
        val plain = plainReport()
        val observedProxy = observedWindow(plain, ProxyConfiguration(ProxyKind.STATIC, 8080, 2))
        assertEquals(tMsg(NetworkRiskCopyKey.VERDICT_WARNING), mapper.map(observedProxy).verdict)
        assertEquals(tMsg(NetworkRiskCopyKey.SUMMARY_READY), mapper.map(observedProxy).summary)

        val incomplete = observedProxy.copy(
            modules = listOf(
                com.eltavine.duckdetector.features.networkrisk.domain.ProxyModuleEvidence(
                    com.eltavine.duckdetector.features.networkrisk.domain.ProxyDeployment.BOX_FOR_ROOT,
                    NetworkObservation(ObservationState.UNAVAILABLE, failure = ProbeFailure.INVALID_METADATA),
                ),
            ),
        )
        assertEquals(tMsg(NetworkRiskCopyKey.VERDICT_WARNING_INCOMPLETE), mapper.map(incomplete).verdict)
        assertEquals(tMsg(NetworkRiskCopyKey.SUMMARY_READY_INCOMPLETE), mapper.map(incomplete).summary)

        val observedClient = NetworkClientEvidence(
            "com.example.client", "Client", ObservationState.OBSERVED, ClientIdentity.SIGNATURE_VERIFIED,
            "1.0", ObservationState.OBSERVED,
        )
        val warningChanged = plain.copy(
            network = window(plainSnapshot(), SampleConsistency.CHANGED),
            clients = NetworkClientInventory(
                com.eltavine.duckdetector.capability.packageinventory.domain.InstalledPackageVisibility.RESTRICTED,
                ObservationState.OBSERVED,
                listOf(observedClient),
            ),
        )
        assertEquals(tMsg(NetworkRiskCopyKey.VERDICT_WARNING_CHANGED), mapper.map(warningChanged).verdict)
        assertEquals(tMsg(NetworkRiskCopyKey.SUMMARY_READY), mapper.map(warningChanged).summary)

        val probeError = plain.copy(
            network = window(
                plainSnapshot().copy(
                    defaultProxy = NetworkObservation(ObservationState.UNAVAILABLE, failure = ProbeFailure.PLATFORM_FAILURE),
                ),
            ),
        )
        assertEquals(tMsg(NetworkRiskCopyKey.VERDICT_INCOMPLETE), mapper.map(probeError).verdict)
        assertEquals(tMsg(NetworkRiskCopyKey.SUMMARY_READY_INCOMPLETE), mapper.map(probeError).summary)

        val changed = plain.copy(network = window(plainSnapshot(), SampleConsistency.CHANGED))
        assertEquals(tMsg(NetworkRiskCopyKey.VERDICT_CHANGED), mapper.map(changed).verdict)
        assertEquals(tMsg(NetworkRiskCopyKey.SUMMARY_READY), mapper.map(changed).summary)

        val changedWithError = probeError.copy(network = probeError.network?.copy(consistency = SampleConsistency.CHANGED))
        assertEquals(tMsg(NetworkRiskCopyKey.VERDICT_INCOMPLETE), mapper.map(changedWithError).verdict)
        assertEquals(tMsg(NetworkRiskCopyKey.SUMMARY_READY_INCOMPLETE), mapper.map(changedWithError).summary)
    }

    @Test
    fun `changed sample turns header states inconclusive without converting client warning`() {
        val observedClient = NetworkClientEvidence(
            "com.example.client", "Client", ObservationState.OBSERVED, ClientIdentity.SIGNATURE_VERIFIED,
            "1.0", ObservationState.OBSERVED,
        )
        val report = plainReport().copy(
            network = window(plainSnapshot(), SampleConsistency.CHANGED),
            clients = NetworkClientInventory(
                com.eltavine.duckdetector.capability.packageinventory.domain.InstalledPackageVisibility.RESTRICTED,
                ObservationState.OBSERVED,
                listOf(observedClient),
            ),
        )
        val copy = mapper.map(report)

        val vpn = copy.header(NetworkRiskHeaderFact.VPN_TRANSPORT)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_INCONCLUSIVE), vpn.value)
        assertInfo(vpn.status, InfoKind.SUPPORT)
        val http = copy.header(NetworkRiskHeaderFact.HTTP_PROXY)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_INCONCLUSIVE), http.value)
        assertInfo(http.status, InfoKind.SUPPORT)
        assertWarning(copy.header(NetworkRiskHeaderFact.CLIENT_PACKAGES).status)
    }

    @Test
    fun `copy mirrors canonical model while keeping canonical fields`() {
        listOf(plainReport(), richReport(), NetworkRiskReport.loading(), NetworkRiskReport.failed("x")).forEach { report ->
            val model = NetworkRiskCardModelMapper().map(report)
            assertEquals(mapper.map(report), model.copy)
            assertEquals("Network Risk", model.title)
            assertNotNull(model.summary)
        }
    }

    private fun collect(copy: NetworkRiskCardCopy): Set<CopyKey> = buildSet {
        addAll(copy.title.keys())
        addAll(copy.subtitle.keys())
        addAll(copy.verdict.keys())
        addAll(copy.summary.keys())
        copy.headerFacts.forEach { fact ->
            addAll(fact.label.keys())
            addAll(fact.value.keys())
            addAll(fact.detail.keys())
        }
        copy.sections.forEach { section ->
            addAll(section.title.keys())
            section.rows.forEach { row ->
                addAll(row.label.keys())
                addAll(row.value.keys())
                addAll(row.detail.keys())
            }
        }
    }

    @Test
    fun `every copy key is reachable from a mapped report state`() {
        val plain = plainReport()
        val reports = buildList {
            add(plain)
            add(richReport())
            add(richReport(consistency = SampleConsistency.CHANGED, comparison = ProxySourceComparison.SOURCE_UNAVAILABLE))
            add(richReport(defaultHandle = DEFAULT_HANDLE, boundHandle = DEFAULT_HANDLE))
            add(NetworkRiskReport.loading())
            add(NetworkRiskReport(NetworkRiskStage.FAILED))
            add(NetworkRiskReport.failed("raw failure"))
            add(observedWindow(plain, ProxyConfiguration(ProxyKind.STATIC, 8080, 2)))
            add(observedWindow(plain, ProxyConfiguration(ProxyKind.PAC, 0, 0)))
            add(plain.copy(network = window(plainSnapshot(), SampleConsistency.CHANGED)))
            add(
                plain.copy(
                    network = window(plainSnapshot(), SampleConsistency.CHANGED),
                    clients = NetworkClientInventory(
                        com.eltavine.duckdetector.capability.packageinventory.domain.InstalledPackageVisibility.RESTRICTED,
                        ObservationState.OBSERVED,
                        listOf(
                            NetworkClientEvidence(
                                "com.example.client", "Client", ObservationState.OBSERVED,
                                ClientIdentity.SIGNATURE_VERIFIED, "1.0", ObservationState.OBSERVED,
                            ),
                        ),
                    ),
                ),
            )
            ObservationState.entries.forEach { state ->
                add(plain.copy(network = window(plainSnapshot().copy(defaultNetwork = NetworkObservation(state)))))
            }
            ProbeFailure.entries.forEach { failure ->
                val snapshot = plainSnapshot().copy(
                    defaultNetwork = NetworkObservation(ObservationState.UNAVAILABLE, failure = failure),
                )
                add(plain.copy(network = window(snapshot)))
            }
            ProxySourceComparison.entries.forEach { comparison ->
                val snapshot = plainSnapshot().copy(
                    proxySources = ProxySourceCheck(NetworkObservation.observed(7890), comparison),
                )
                add(plain.copy(network = window(snapshot)))
            }
        }
        val keys = reports.flatMap { collect(mapper.map(it)) }.toSet()

        assertEquals(NetworkRiskCopyKey.entries.toSet(), keys)
        assertEquals(103, NetworkRiskCopyKey.entries.size)
    }
}
