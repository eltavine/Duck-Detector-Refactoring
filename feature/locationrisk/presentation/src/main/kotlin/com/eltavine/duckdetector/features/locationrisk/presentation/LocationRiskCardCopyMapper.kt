package com.eltavine.duckdetector.features.locationrisk.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.locationrisk.domain.CachedLocationContext
import com.eltavine.duckdetector.features.locationrisk.domain.LocationRiskReport
import com.eltavine.duckdetector.features.locationrisk.domain.LocationRiskStage
import com.eltavine.duckdetector.features.locationrisk.domain.LocationState
import com.eltavine.duckdetector.features.locationrisk.domain.hasMockEvidence
import com.eltavine.duckdetector.features.locationrisk.presentation.copy.LocationRiskCopyKey
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskCardCopy
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskHeaderFact
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskHeaderFactCopy

/** Pure-JVM mapper from typed report facts to all visible card copy. */
internal class LocationRiskCardCopyMapper(
    private val sections: LocationRiskCardCopySections = LocationRiskCardCopySections(),
) {
    fun map(report: LocationRiskReport): LocationRiskCardCopy {
        val ready = report.stage == LocationRiskStage.READY
        val mismatches = report.contracts.count { it.state == LocationState.OBSERVED }
        val partialContracts = report.contracts.any {
            it.state == LocationState.UNAVAILABLE ||
                it.state == LocationState.PERMISSION_LIMITED ||
                it.state == LocationState.INCONCLUSIVE
        }
        val mockSamples = report.cache?.samples.orEmpty().count { it.hasMockEvidence() }
        return LocationRiskCardCopy(
            title = message(LocationRiskCopyKey.TITLE),
            subtitle = message(LocationRiskCopyKey.SUBTITLE),
            verdict = verdict(report, mismatches, mockSamples, partialContracts),
            summary = if (report.stage == LocationRiskStage.FAILED) {
                report.errorMessage?.let { UiText.Literal(it) } ?: message(LocationRiskCopyKey.SUMMARY_FAILED)
            } else {
                message(LocationRiskCopyKey.SUMMARY_WARNING)
            },
            headerFacts = headerFacts(report, ready, mismatches, partialContracts, mockSamples),
            sections = if (ready) sections.build(report) else emptyList(),
        )
    }

    private fun verdict(
        report: LocationRiskReport,
        mismatches: Int,
        mockSamples: Int,
        partialContracts: Boolean,
    ): UiText = when {
        report.stage == LocationRiskStage.LOADING -> message(LocationRiskCopyKey.VERDICT_LOADING)
        report.stage == LocationRiskStage.FAILED -> message(LocationRiskCopyKey.VERDICT_FAILED)
        mismatches > 0 -> message(LocationRiskCopyKey.VERDICT_CONTRACT_MISMATCH)
        mockSamples > 0 -> message(LocationRiskCopyKey.VERDICT_CACHED_MOCK)
        report.installedPackage?.state == LocationState.OBSERVED ->
            message(LocationRiskCopyKey.VERDICT_REFERENCE_PACKAGE)
        partialContracts && report.contracts.any { it.state == LocationState.NOT_OBSERVED } ->
            message(LocationRiskCopyKey.VERDICT_PARTIAL)
        report.contracts.any { it.state == LocationState.NOT_OBSERVED } ->
            message(LocationRiskCopyKey.VERDICT_NO_MISMATCH)
        else -> message(LocationRiskCopyKey.VERDICT_NOT_EVALUATED)
    }

    private fun headerFacts(
        report: LocationRiskReport,
        ready: Boolean,
        mismatches: Int,
        partialContracts: Boolean,
        mockSamples: Int,
    ): List<LocationRiskHeaderFactCopy> {
        val contractsState = when {
            !ready || report.contracts.isEmpty() -> LocationState.UNAVAILABLE
            mismatches > 0 -> LocationState.OBSERVED
            partialContracts -> LocationState.INCONCLUSIVE
            else -> LocationState.NOT_OBSERVED
        }
        val installed = report.installedPackage
        val cache = report.cache
        return listOf(
            headerFact(
                LocationRiskHeaderFact.LOCAL_CONTRACTS,
                LocationRiskCopyKey.LABEL_FACT_LOCAL_CONTRACTS,
                contractsState,
                LocationRiskCopyKey.DETAIL_CONTRACTS,
                mismatches > 0,
            ),
            headerFact(
                LocationRiskHeaderFact.CACHED_MOCK_MARKS,
                LocationRiskCopyKey.LABEL_FACT_CACHED_MOCK_MARKS,
                if (mockSamples > 0) LocationState.OBSERVED else cachedMockState(cache),
                LocationRiskCopyKey.DETAIL_CACHED_MOCK_MARKS,
                mockSamples > 0,
            ),
            headerFact(
                LocationRiskHeaderFact.REFERENCE_PACKAGE,
                LocationRiskCopyKey.LABEL_FACT_REFERENCE_PACKAGE,
                installed?.state ?: LocationState.UNAVAILABLE,
                LocationRiskCopyKey.DETAIL_REFERENCE_PACKAGE,
                installed?.state == LocationState.OBSERVED,
            ),
            headerFact(
                LocationRiskHeaderFact.CACHE_ACCESS,
                LocationRiskCopyKey.LABEL_FACT_CACHE_ACCESS,
                cache?.state ?: LocationState.UNAVAILABLE,
                LocationRiskCopyKey.DETAIL_CACHE_ACCESS,
                warning = false,
            ),
        )
    }

    private fun cachedMockState(cache: CachedLocationContext?): LocationState = when {
        cache == null -> LocationState.UNAVAILABLE
        cache.state != LocationState.OBSERVED -> cache.state
        cache.samples.any { it.mockMarked == false } && cache.samples.any { it.mockMarked == null } ->
            LocationState.INCONCLUSIVE
        cache.samples.any { it.mockMarked == false } -> LocationState.NOT_OBSERVED
        else -> LocationState.UNAVAILABLE
    }

    private fun headerFact(
        fact: LocationRiskHeaderFact,
        labelKey: LocationRiskCopyKey,
        state: LocationState,
        detailKey: LocationRiskCopyKey,
        warning: Boolean,
    ): LocationRiskHeaderFactCopy = LocationRiskHeaderFactCopy(
        fact = fact,
        label = message(labelKey),
        value = locationStateText(state),
        status = rowStatus(warning, failure = null),
        detail = message(detailKey),
    )
}
