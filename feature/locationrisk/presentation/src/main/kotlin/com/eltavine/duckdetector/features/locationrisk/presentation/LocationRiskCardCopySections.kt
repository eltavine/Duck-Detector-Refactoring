package com.eltavine.duckdetector.features.locationrisk.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.locationrisk.domain.CacheAge
import com.eltavine.duckdetector.features.locationrisk.domain.CachedLocationContext
import com.eltavine.duckdetector.features.locationrisk.domain.CachedLocationCheck
import com.eltavine.duckdetector.features.locationrisk.domain.LocationContractCheck
import com.eltavine.duckdetector.features.locationrisk.domain.LocationContract
import com.eltavine.duckdetector.features.locationrisk.domain.LocationPackageContext
import com.eltavine.duckdetector.features.locationrisk.domain.LocationPermission
import com.eltavine.duckdetector.features.locationrisk.domain.LocationRiskReport
import com.eltavine.duckdetector.features.locationrisk.domain.LocationState
import com.eltavine.duckdetector.features.locationrisk.domain.hasMockEvidence
import com.eltavine.duckdetector.features.locationrisk.presentation.copy.LocationRiskCopyKey
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskDetailRowCopy
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskSectionCopy
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskSectionKey

private const val VIRTUAL_LOCATION_PACKAGE = "com.vincenthzr.locationspoofer"
private const val SOURCE_REVISION = "dcbe6203"
private const val UNKNOWN_VISIBILITY = "UNKNOWN"

internal class LocationRiskCardCopySections {
    fun build(report: LocationRiskReport): List<LocationRiskSectionCopy> = listOf(
        LocationRiskSectionCopy(
            key = LocationRiskSectionKey.CONTRACTS,
            title = message(LocationRiskCopyKey.SECTION_CONTRACTS),
            rows = contractRows(report.contracts),
        ),
        LocationRiskSectionCopy(
            key = LocationRiskSectionKey.CACHE,
            title = message(LocationRiskCopyKey.SECTION_CACHE),
            rows = cacheRows(report.cache),
        ),
        LocationRiskSectionCopy(
            key = LocationRiskSectionKey.PACKAGE,
            title = message(LocationRiskCopyKey.SECTION_PACKAGE),
            rows = packageRows(report.installedPackage),
        ),
        LocationRiskSectionCopy(
            key = LocationRiskSectionKey.SCOPE,
            title = message(LocationRiskCopyKey.SECTION_SCOPE),
            rows = scopeRows(),
        ),
    )

    private fun contractRows(contracts: List<LocationContractCheck>): List<LocationRiskDetailRowCopy> =
        contracts.map { check ->
            val fields: TextArg = if (check.mismatches.isEmpty()) {
                TextArg.Nested(message(LocationRiskCopyKey.VALUE_NONE))
            } else {
                TextArg.Literal(check.mismatches.joinToString())
            }
            val synthetic = message(LocationRiskCopyKey.DETAIL_SYNTHETIC, fields)
            val setMock = if (check.contract == LocationContract.MOCK_FLAG) {
                suffix(message(LocationRiskCopyKey.DETAIL_SETMOCK))
            } else {
                TextArg.Literal("")
            }
            val detail = message(
                LocationRiskCopyKey.DETAIL_COMPOSE_THREE,
                TextArg.Nested(synthetic),
                failureSuffix(check.failure),
                setMock,
            )
            detailRow(
                label = contractLabel(check.contract),
                state = check.state,
                detail = detail,
                warning = check.state == LocationState.OBSERVED,
                failure = check.failure,
            )
        }

    private fun cacheRows(cache: CachedLocationContext?): List<LocationRiskDetailRowCopy> = buildList {
        val permission = permissionText(cache?.permission ?: LocationPermission.NONE)
        val switch = switchText(cache?.locationEnabled)
        val sampleStart: TextArg = cache?.sampledAtElapsedMs
            ?.let { TextArg.Count(it) }
            ?: TextArg.Nested(message(LocationRiskCopyKey.VALUE_NOT_SAMPLED))
        val detail = message(
            LocationRiskCopyKey.DETAIL_CACHE_COLLECTION,
            TextArg.Nested(permission),
            TextArg.Nested(switch),
            sampleStart,
            failureSuffix(cache?.failure),
        )
        add(
            detailRow(
                label = message(LocationRiskCopyKey.LABEL_CACHE_COLLECTION),
                state = cache?.state ?: LocationState.UNAVAILABLE,
                detail = detail,
                failure = cache?.failure,
            ),
        )
        cache?.samples.orEmpty().forEach { sample ->
            addAll(sampleRows(sample))
        }
    }

    private fun sampleRows(sample: CachedLocationCheck): List<LocationRiskDetailRowCopy> {
        val provider = providerText(sample.provider)
        val age = ageText(sample.age)
        val mockRow = detailRow(
            label = message(LocationRiskCopyKey.ROW_SAMPLE_MOCK_MARKER, TextArg.Nested(provider)),
            state = sample.state,
            detail = message(
                LocationRiskCopyKey.DETAIL_SAMPLE,
                TextArg.Nested(age),
                failureSuffix(sample.failure),
            ),
            warning = sample.hasMockEvidence(),
            failure = sample.failure,
        )
        val needsFreshness = sample.ageFailure != null ||
            sample.mockMarked != null && (
                sample.age == CacheAge.FUTURE ||
                    sample.age == CacheAge.UNKNOWN ||
                    sample.age == CacheAge.STALE
                )
        if (!needsFreshness) return listOf(mockRow)
        val freshnessRow = detailRow(
            label = message(LocationRiskCopyKey.ROW_SAMPLE_FRESHNESS, TextArg.Nested(provider)),
            state = LocationState.INCONCLUSIVE,
            detail = message(
                LocationRiskCopyKey.DETAIL_FRESHNESS,
                TextArg.Nested(age),
                failureSuffix(sample.ageFailure),
            ),
            failure = sample.ageFailure,
        )
        return listOf(mockRow, freshnessRow)
    }

    private fun packageRows(installed: LocationPackageContext?): List<LocationRiskDetailRowCopy> =
        listOf(
            detailRow(
                label = message(LocationRiskCopyKey.LABEL_VIRTUAL_LOCATION_PACKAGE),
                state = installed?.state ?: LocationState.UNAVAILABLE,
                detail = message(
                    LocationRiskCopyKey.DETAIL_VIRTUAL_LOCATION_PACKAGE,
                    TextArg.Literal(VIRTUAL_LOCATION_PACKAGE),
                    TextArg.Literal(SOURCE_REVISION),
                ),
                warning = installed?.state == LocationState.OBSERVED,
            ),
            detailRow(
                label = message(LocationRiskCopyKey.LABEL_PACKAGE_VISIBILITY),
                state = installed?.let {
                    if (it.failure == null) LocationState.OBSERVED else it.state
                } ?: LocationState.UNAVAILABLE,
                detail = message(
                    LocationRiskCopyKey.DETAIL_PACKAGE_VISIBILITY,
                    TextArg.Literal(installed?.visibility ?: UNKNOWN_VISIBILITY),
                ),
                failure = installed?.failure,
            ),
        )

    private fun scopeRows(): List<LocationRiskDetailRowCopy> = listOf(
        detailRow(
            label = message(LocationRiskCopyKey.LABEL_OBSERVATION_BOUNDARY),
            state = LocationState.INCONCLUSIVE,
            detail = message(LocationRiskCopyKey.DETAIL_OBSERVATION_BOUNDARY),
        ),
        detailRow(
            label = message(LocationRiskCopyKey.LABEL_LEGITIMATE_CONTEXTS),
            state = LocationState.OBSERVED,
            detail = message(LocationRiskCopyKey.DETAIL_LEGITIMATE_CONTEXTS),
        ),
        detailRow(
            label = message(LocationRiskCopyKey.LABEL_DATA_BUDGET),
            state = LocationState.OBSERVED,
            detail = message(LocationRiskCopyKey.DETAIL_DATA_BUDGET),
        ),
    )
}
