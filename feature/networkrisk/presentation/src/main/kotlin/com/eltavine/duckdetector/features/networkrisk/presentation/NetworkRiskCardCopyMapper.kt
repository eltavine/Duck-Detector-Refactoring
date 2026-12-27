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

package com.eltavine.duckdetector.features.networkrisk.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkRiskReport
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkRiskStage
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkSampleWindow
import com.eltavine.duckdetector.features.networkrisk.domain.ObservationState
import com.eltavine.duckdetector.features.networkrisk.domain.SampleConsistency
import com.eltavine.duckdetector.features.networkrisk.domain.hasProbeErrors
import com.eltavine.duckdetector.features.networkrisk.domain.hasWarningEvidence
import com.eltavine.duckdetector.features.networkrisk.domain.stateFor
import com.eltavine.duckdetector.features.networkrisk.domain.vpnState
import com.eltavine.duckdetector.features.networkrisk.presentation.copy.NetworkRiskCopyKey
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskCardCopy
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskDetailRowCopy
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskHeaderFact
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskHeaderFactCopy
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskSectionCopy
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskSectionKind

/** Builds locale-independent copy descriptors solely from typed report values. */
class NetworkRiskCardCopyMapper {

    fun map(report: NetworkRiskReport): NetworkRiskCardCopy {
        val window = report.network
        val hits = report.clients?.clients.orEmpty().count { it.state == ObservationState.OBSERVED }
        val probeErrors = report.stage == NetworkRiskStage.READY && report.hasProbeErrors()
        val warning = report.hasWarningEvidence()
        return NetworkRiskCardCopy(
            title = message(NetworkRiskCopyKey.TITLE),
            subtitle = message(NetworkRiskCopyKey.SUBTITLE),
            verdict = message(verdictKey(report, window, warning, probeErrors)),
            summary = summary(report, probeErrors),
            headerFacts = listOf(
                vpnTransportFact(window),
                httpProxyFact(window),
                clientPackagesFact(report, hits),
                activeTestsFact(),
            ),
            sections = if (report.stage != NetworkRiskStage.READY) {
                emptyList()
            } else {
                listOf(
                    section(NetworkRiskSectionKind.NETWORKS, window?.networkCopyRows().orEmpty()),
                    section(NetworkRiskSectionKind.PROXY, window?.proxyCopyRows().orEmpty()),
                    section(NetworkRiskSectionKind.CLIENTS, report.clientCopyRows()),
                    section(NetworkRiskSectionKind.MODULES, report.moduleCopyRows()),
                    section(NetworkRiskSectionKind.SCAN, report.scanCopyRows()),
                )
            },
        )
    }

    private fun verdictKey(
        report: NetworkRiskReport,
        window: NetworkSampleWindow?,
        warning: Boolean,
        probeErrors: Boolean,
    ): NetworkRiskCopyKey = when {
        report.stage == NetworkRiskStage.LOADING -> NetworkRiskCopyKey.VERDICT_LOADING
        report.stage == NetworkRiskStage.FAILED -> NetworkRiskCopyKey.VERDICT_FAILED
        warning && probeErrors -> NetworkRiskCopyKey.VERDICT_WARNING_INCOMPLETE
        warning && window?.consistency == SampleConsistency.CHANGED ->
            NetworkRiskCopyKey.VERDICT_WARNING_CHANGED
        warning -> NetworkRiskCopyKey.VERDICT_WARNING
        probeErrors -> NetworkRiskCopyKey.VERDICT_INCOMPLETE
        window?.consistency == SampleConsistency.CHANGED -> NetworkRiskCopyKey.VERDICT_CHANGED
        else -> NetworkRiskCopyKey.VERDICT_COLLECTED
    }

    private fun summary(report: NetworkRiskReport, probeErrors: Boolean): UiText = when (report.stage) {
        NetworkRiskStage.LOADING -> message(NetworkRiskCopyKey.SUMMARY_LOADING)
        NetworkRiskStage.FAILED -> report.errorMessage?.let(::raw)
            ?: message(NetworkRiskCopyKey.SUMMARY_FAILED)
        NetworkRiskStage.READY -> message(
            if (probeErrors) NetworkRiskCopyKey.SUMMARY_READY_INCOMPLETE
            else NetworkRiskCopyKey.SUMMARY_READY,
        )
    }

    private fun vpnTransportFact(window: NetworkSampleWindow?): NetworkRiskHeaderFactCopy {
        val state = window?.vpnState() ?: ObservationState.UNAVAILABLE
        return NetworkRiskHeaderFactCopy(
            fact = NetworkRiskHeaderFact.VPN_TRANSPORT,
            label = message(NetworkRiskCopyKey.FACT_VPN_TRANSPORT),
            value = state.copyLabel(),
            status = observationStatus(state, warning = true),
            detail = message(NetworkRiskCopyKey.FACT_VPN_TRANSPORT_DETAIL),
        )
    }

    private fun httpProxyFact(window: NetworkSampleWindow?): NetworkRiskHeaderFactCopy {
        val state = window?.stateFor(window.snapshot.defaultProxy.state)
            ?: ObservationState.UNAVAILABLE
        return NetworkRiskHeaderFactCopy(
            fact = NetworkRiskHeaderFact.HTTP_PROXY,
            label = message(NetworkRiskCopyKey.FACT_HTTP_PROXY),
            value = state.copyLabel(),
            status = observationStatus(state, warning = true),
            detail = message(NetworkRiskCopyKey.FACT_HTTP_PROXY_DETAIL),
        )
    }

    private fun clientPackagesFact(
        report: NetworkRiskReport,
        hits: Int,
    ): NetworkRiskHeaderFactCopy {
        val state = report.clients?.state ?: ObservationState.UNAVAILABLE
        val value = if (state == ObservationState.OBSERVED) {
            UiText.Plural(
                key = NetworkRiskCopyKey.CLIENT_PACKAGE_MATCH_COUNT,
                count = hits.toLong(),
                args = listOf(countArg(hits)),
            )
        } else {
            message(NetworkRiskCopyKey.VALUE_UNKNOWN)
        }
        return NetworkRiskHeaderFactCopy(
            fact = NetworkRiskHeaderFact.CLIENT_PACKAGES,
            label = message(NetworkRiskCopyKey.FACT_CLIENT_PACKAGES),
            value = value,
            status = observationStatus(state, warning = hits > 0),
            detail = message(NetworkRiskCopyKey.FACT_CLIENT_PACKAGES_DETAIL),
        )
    }

    private fun activeTestsFact(): NetworkRiskHeaderFactCopy = NetworkRiskHeaderFactCopy(
        fact = NetworkRiskHeaderFact.ACTIVE_TESTS,
        label = message(NetworkRiskCopyKey.FACT_ACTIVE_TESTS),
        value = message(NetworkRiskCopyKey.VALUE_DISABLED),
        status = observationStatus(ObservationState.UNAVAILABLE),
        detail = message(NetworkRiskCopyKey.FACT_ACTIVE_TESTS_DETAIL),
    )

    private fun section(
        kind: NetworkRiskSectionKind,
        rows: List<NetworkRiskDetailRowCopy>,
    ): NetworkRiskSectionCopy = NetworkRiskSectionCopy(
        kind = kind,
        title = message(kind.titleKey),
        rows = rows,
    )
}
