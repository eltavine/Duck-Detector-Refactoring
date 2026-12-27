package com.eltavine.duckdetector.features.locationrisk.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.locationrisk.domain.CacheAge
import com.eltavine.duckdetector.features.locationrisk.domain.CachedProvider
import com.eltavine.duckdetector.features.locationrisk.domain.LocationContract
import com.eltavine.duckdetector.features.locationrisk.domain.LocationFailure
import com.eltavine.duckdetector.features.locationrisk.domain.LocationField
import com.eltavine.duckdetector.features.locationrisk.domain.LocationPermission
import com.eltavine.duckdetector.features.locationrisk.domain.LocationState
import com.eltavine.duckdetector.features.locationrisk.presentation.copy.LocationRiskCopyKey
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskDetailRowCopy
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskSectionCopy
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskSectionKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LocationRiskCardCopySectionsTest {
    @Test fun contractRowsComposeTypedCopyWithLiteralMismatchEvidenceAndSetMockSuffix() {
        val report = report(
            contracts = listOf(
                contract(LocationContract.VALUES, LocationState.OBSERVED, setOf(LocationField.LATITUDE, LocationField.LONGITUDE), LocationFailure.ACCESS_DENIED),
                contract(LocationContract.OPTIONAL_FIELDS, LocationState.INCONCLUSIVE, failure = LocationFailure.PLATFORM_FAILURE),
                contract(LocationContract.RESET, LocationState.NOT_OBSERVED),
                contract(LocationContract.MOCK_FLAG, LocationState.UNAVAILABLE, setOf(LocationField.MOCK_FLAG), LocationFailure.PROVIDER_ABSENT),
            ),
        )
        val rows = mappedCopy(report).section(LocationRiskSectionKey.CONTRACTS).rows
        assertEquals(4, rows.size)
        assertContractRow(
            rows[0],
            LocationRiskCopyKey.LABEL_CONTRACT_VALUES,
            LocationState.OBSERVED,
            DetectorStatus.warning(),
            TextArg.Literal("LATITUDE, LONGITUDE"),
            failureArg(LocationFailure.ACCESS_DENIED),
            TextArg.Literal(""),
        )
        assertContractRow(
            rows[1],
            LocationRiskCopyKey.LABEL_CONTRACT_OPTIONAL_FIELDS,
            LocationState.INCONCLUSIVE,
            DetectorStatus.info(InfoKind.ERROR),
            TextArg.Nested(message(LocationRiskCopyKey.VALUE_NONE)),
            failureArg(LocationFailure.PLATFORM_FAILURE),
            TextArg.Literal(""),
        )
        assertContractRow(
            rows[2],
            LocationRiskCopyKey.LABEL_CONTRACT_RESET,
            LocationState.NOT_OBSERVED,
            DetectorStatus.info(InfoKind.SUPPORT),
            TextArg.Nested(message(LocationRiskCopyKey.VALUE_NONE)),
            TextArg.Literal(""),
            TextArg.Literal(""),
        )
        assertContractRow(
            rows[3],
            LocationRiskCopyKey.LABEL_CONTRACT_MOCK_FLAG,
            LocationState.UNAVAILABLE,
            DetectorStatus.info(InfoKind.SUPPORT),
            TextArg.Literal("MOCK_FLAG"),
            failureArg(LocationFailure.PROVIDER_ABSENT),
            TextArg.Nested(
                message(LocationRiskCopyKey.DETAIL_SPACE_PREFIX, TextArg.Nested(message(LocationRiskCopyKey.DETAIL_SETMOCK))),
            ),
        )
    }

    @Test fun everyStateAndFailureChangesOnlyTypedValueAndStatus() {
        for (state in LocationState.entries) {
            val row = mappedCopy(report(contracts = listOf(contract(state = state)))).section(LocationRiskSectionKey.CONTRACTS).rows.single()
            assertEquals(locationStateText(state), row.value)
            val warning = state == LocationState.OBSERVED
            assertEquals(warning, row.status == DetectorStatus.warning())
            if (!warning) assertEquals(DetectorStatus.info(InfoKind.SUPPORT), row.status)
        }
        for (failure in LocationFailure.entries) {
            val row = mappedCopy(
                report(contracts = listOf(contract(state = LocationState.UNAVAILABLE, failure = failure))),
            ).section(LocationRiskSectionKey.CONTRACTS).rows.single()
            val expectedStatus = if (failure == LocationFailure.PLATFORM_FAILURE) {
                DetectorStatus.info(InfoKind.ERROR)
            } else {
                DetectorStatus.info(InfoKind.SUPPORT)
            }
            assertEquals(expectedStatus, row.status)
            assertEquals(
                message(
                    LocationRiskCopyKey.DETAIL_COMPOSE_THREE,
                    TextArg.Nested(message(LocationRiskCopyKey.DETAIL_SYNTHETIC, missingValue(LocationRiskCopyKey.VALUE_NONE))),
                    failureArg(failure),
                    TextArg.Literal(""),
                ),
                row.detail,
            )
        }
    }

    @Test fun cacheWithoutContextUsesUnavailableStateAndTypedMissingValues() {
        val rows = mappedCopy(report()).section(LocationRiskSectionKey.CACHE).rows
        assertEquals(1, rows.size)
        val row = rows.single()
        assertEquals(message(LocationRiskCopyKey.LABEL_CACHE_COLLECTION), row.label)
        assertEquals(message(LocationRiskCopyKey.STATE_UNAVAILABLE), row.value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), row.status)
        assertEquals(
            message(
                LocationRiskCopyKey.DETAIL_CACHE_COLLECTION,
                missingValue(LocationRiskCopyKey.PERMISSION_NONE),
                missingValue(LocationRiskCopyKey.SWITCH_UNKNOWN),
                missingValue(LocationRiskCopyKey.VALUE_NOT_SAMPLED),
                TextArg.Literal(""),
            ),
            row.detail,
        )
    }

    @Test fun cacheCollectionUsesTypedPermissionSwitchFailureAndCountForSampleStart() {
        val base = cached(
            state = LocationState.PERMISSION_LIMITED,
            permission = LocationPermission.APPROXIMATE,
            enabled = false,
            sampledAt = 1_234_567L,
            failure = LocationFailure.PLATFORM_FAILURE,
        )
        val row = mappedCopy(report(cache = base)).section(LocationRiskSectionKey.CACHE).rows.single()
        assertEquals(DetectorStatus.info(InfoKind.ERROR), row.status)
        assertEquals(
            message(
                LocationRiskCopyKey.DETAIL_CACHE_COLLECTION,
                missingValue(LocationRiskCopyKey.PERMISSION_APPROXIMATE),
                missingValue(LocationRiskCopyKey.SWITCH_OFF),
                TextArg.Count(1_234_567L),
                failureArg(LocationFailure.PLATFORM_FAILURE),
            ),
            row.detail,
        )
        for (permission in LocationPermission.entries) {
            val permissionRow = mappedCopy(report(cache = cached(permission = permission))).section(LocationRiskSectionKey.CACHE).rows.first()
            val detail = permissionRow.detail as UiText.Message
            assertEquals(permissionText(permission), (detail.args[0] as TextArg.Nested).text)
        }
        for ((enabled, key) in listOf(true to LocationRiskCopyKey.SWITCH_ON, false to LocationRiskCopyKey.SWITCH_OFF, null to LocationRiskCopyKey.SWITCH_UNKNOWN)) {
            val detail = mappedCopy(report(cache = cached(enabled = enabled))).section(LocationRiskSectionKey.CACHE).rows.first().detail as UiText.Message
            assertEquals(message(key), (detail.args[1] as TextArg.Nested).text)
        }
        assertEquals(TextArg.Count(0L), (mappedCopy(report(cache = cached(sampledAt = 0L))).section(LocationRiskSectionKey.CACHE).rows.first().detail as UiText.Message).args[2])
    }

    @Test fun sampleRowsMapProvidersAgesFailuresAndFreshnessBranch() {
        val samples = listOf(
            sample(CachedProvider.GPS, LocationState.OBSERVED, true, CacheAge.RECENT),
            sample(CachedProvider.NETWORK, LocationState.NOT_OBSERVED, false, CacheAge.STALE, LocationFailure.ACCESS_DENIED),
            sample(CachedProvider.PASSIVE, LocationState.OBSERVED, null, CacheAge.FUTURE, LocationFailure.PLATFORM_FAILURE, LocationFailure.PLATFORM_FAILURE),
            sample(CachedProvider.GPS, LocationState.UNAVAILABLE, true, CacheAge.RECENT, ageFailure = LocationFailure.NO_CACHE),
        )
        val rows = mappedCopy(report(cache = cached(samples = samples))).section(LocationRiskSectionKey.CACHE).rows.drop(1)
        assertEquals(7, rows.size)

        assertEquals(
            message(LocationRiskCopyKey.ROW_SAMPLE_MOCK_MARKER, missingValue(LocationRiskCopyKey.PROVIDER_GPS)),
            rows[0].label,
        )
        assertEquals(locationStateText(LocationState.OBSERVED), rows[0].value)
        assertEquals(DetectorStatus.warning(), rows[0].status)
        assertEquals(
            message(LocationRiskCopyKey.DETAIL_SAMPLE, missingValue(LocationRiskCopyKey.AGE_RECENT), TextArg.Literal("")),
            rows[0].detail,
        )

        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), rows[1].status)
        assertEquals(
            message(
                LocationRiskCopyKey.DETAIL_SAMPLE,
                missingValue(LocationRiskCopyKey.AGE_STALE),
                failureArg(LocationFailure.ACCESS_DENIED),
            ),
            rows[1].detail,
        )

        val freshness = rows[2]
        assertEquals(
            message(LocationRiskCopyKey.ROW_SAMPLE_FRESHNESS, missingValue(LocationRiskCopyKey.PROVIDER_NETWORK)),
            freshness.label,
        )
        assertEquals(locationStateText(LocationState.INCONCLUSIVE), freshness.value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), freshness.status)
        assertEquals(
            message(LocationRiskCopyKey.DETAIL_FRESHNESS, missingValue(LocationRiskCopyKey.AGE_STALE), TextArg.Literal("")),
            freshness.detail,
        )
        assertEquals(DetectorStatus.info(InfoKind.ERROR), rows[3].status)
        assertEquals(
            message(
                LocationRiskCopyKey.DETAIL_SAMPLE,
                missingValue(LocationRiskCopyKey.AGE_FUTURE),
                failureArg(LocationFailure.PLATFORM_FAILURE),
            ),
            rows[3].detail,
        )
        assertEquals(
            message(LocationRiskCopyKey.DETAIL_FRESHNESS, missingValue(LocationRiskCopyKey.AGE_FUTURE), failureArg(LocationFailure.PLATFORM_FAILURE)),
            rows[4].detail,
        )
        assertEquals(DetectorStatus.info(InfoKind.ERROR), rows[4].status)
        assertEquals(
            message(LocationRiskCopyKey.DETAIL_FRESHNESS, missingValue(LocationRiskCopyKey.AGE_RECENT), failureArg(LocationFailure.NO_CACHE)),
            rows[6].detail,
        )
    }

    @Test fun sampleRowStatusesAndProviderKeysAreExhaustive() {
        for (provider in CachedProvider.entries) {
            val row = mappedCopy(report(cache = cached(samples = listOf(sample(provider = provider, mockMarked = false))))).section(LocationRiskSectionKey.CACHE).rows[1]
            assertEquals(message(LocationRiskCopyKey.ROW_SAMPLE_MOCK_MARKER, missingValue(providerKey(provider))), row.label)
            assertEquals(DetectorStatus.info(InfoKind.SUPPORT), row.status)
        }
        for (age in CacheAge.entries) {
            val row = mappedCopy(report(cache = cached(samples = listOf(sample(mockMarked = true, age = age))))).section(LocationRiskSectionKey.CACHE).rows[1]
            val detail = row.detail as UiText.Message
            assertEquals(message(ageKey(age)), (detail.args[0] as TextArg.Nested).text)
            assertEquals(DetectorStatus.warning(), row.status)
        }
        val platformFailure = mappedCopy(
            report(cache = cached(samples = listOf(sample(mockMarked = true, failure = LocationFailure.PLATFORM_FAILURE)))),
        ).section(LocationRiskSectionKey.CACHE).rows[1]
        assertEquals(DetectorStatus.warning(), platformFailure.status)
    }

    @Test fun packageRowsPreserveRawVisibilityAndFixedPackageLiterals() {
        val absent = mappedCopy(report()).section(LocationRiskSectionKey.PACKAGE).rows
        assertEquals(2, absent.size)
        assertEquals(
            message(
                LocationRiskCopyKey.DETAIL_VIRTUAL_LOCATION_PACKAGE,
                TextArg.Literal("com.vincenthzr.locationspoofer"),
                TextArg.Literal("dcbe6203"),
            ),
            absent[0].detail,
        )
        assertEquals(
            message(LocationRiskCopyKey.DETAIL_PACKAGE_VISIBILITY, TextArg.Literal("UNKNOWN")),
            absent[1].detail,
        )
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), absent[0].status)
        assertEquals(locationStateText(LocationState.UNAVAILABLE), absent[1].value)

        val rawVisibility = "VISIBLE_USER_PROFILE: <raw> 权限 & data"
        val observed = mappedCopy(report(installedPackage = installed(state = LocationState.OBSERVED, visibility = rawVisibility)))
            .section(LocationRiskSectionKey.PACKAGE).rows
        assertEquals(DetectorStatus.warning(), observed[0].status)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), observed[1].status)
        assertEquals(locationStateText(LocationState.OBSERVED), observed[1].value)
        assertEquals(message(LocationRiskCopyKey.DETAIL_PACKAGE_VISIBILITY, TextArg.Literal(rawVisibility)), observed[1].detail)

        val denied = mappedCopy(
            report(installedPackage = installed(state = LocationState.PERMISSION_LIMITED, visibility = rawVisibility, failure = LocationFailure.ACCESS_DENIED)),
        ).section(LocationRiskSectionKey.PACKAGE).rows
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), denied[0].status)
        assertEquals(locationStateText(LocationState.PERMISSION_LIMITED), denied[1].value)
        assertEquals(message(LocationRiskCopyKey.DETAIL_PACKAGE_VISIBILITY, TextArg.Literal(rawVisibility)), denied[1].detail)
        val platform = mappedCopy(
            report(installedPackage = installed(state = LocationState.UNAVAILABLE, failure = LocationFailure.PLATFORM_FAILURE)),
        ).section(LocationRiskSectionKey.PACKAGE).rows[1]
        assertEquals(DetectorStatus.info(InfoKind.ERROR), platform.status)
    }

    @Test fun scopeRowsAreFixedFourSectionsWithThreeTypedPrivacyRows() {
        val copy = mappedCopy(report())
        assertEquals(
            listOf(
                LocationRiskCopyKey.LABEL_OBSERVATION_BOUNDARY,
                LocationRiskCopyKey.LABEL_LEGITIMATE_CONTEXTS,
                LocationRiskCopyKey.LABEL_DATA_BUDGET,
            ),
            copy.section(LocationRiskSectionKey.SCOPE).rows.map { (it.label as UiText.Message).key },
        )
        assertEquals(
            listOf(LocationRiskCopyKey.DETAIL_OBSERVATION_BOUNDARY, LocationRiskCopyKey.DETAIL_LEGITIMATE_CONTEXTS, LocationRiskCopyKey.DETAIL_DATA_BUDGET),
            copy.section(LocationRiskSectionKey.SCOPE).rows.map { (it.detail as UiText.Message).key },
        )
        assertEquals(
            listOf(LocationState.INCONCLUSIVE, LocationState.OBSERVED, LocationState.OBSERVED),
            copy.section(LocationRiskSectionKey.SCOPE).rows.map { (it.value as UiText.Message).key }.map { key ->
                when (key) {
                    LocationRiskCopyKey.STATE_INCONCLUSIVE -> LocationState.INCONCLUSIVE
                    LocationRiskCopyKey.STATE_OBSERVED -> LocationState.OBSERVED
                    else -> error("unexpected scope state key $key")
                }
            },
        )
        assertTrue(copy.section(LocationRiskSectionKey.SCOPE).rows.all { it.status == DetectorStatus.info(InfoKind.SUPPORT) })
    }

    private fun assertContractRow(
        row: LocationRiskDetailRowCopy,
        labelKey: LocationRiskCopyKey,
        state: LocationState,
        status: DetectorStatus,
        fields: TextArg,
        failure: TextArg,
        setMock: TextArg,
    ) {
        assertEquals(message(labelKey), row.label)
        assertEquals(locationStateText(state), row.value)
        assertEquals(status, row.status)
        assertEquals(
            message(
                LocationRiskCopyKey.DETAIL_COMPOSE_THREE,
                TextArg.Nested(message(LocationRiskCopyKey.DETAIL_SYNTHETIC, fields)),
                failure,
                setMock,
            ),
            row.detail,
        )
    }

    private fun providerKey(provider: CachedProvider): LocationRiskCopyKey = when (provider) {
        CachedProvider.GPS -> LocationRiskCopyKey.PROVIDER_GPS
        CachedProvider.NETWORK -> LocationRiskCopyKey.PROVIDER_NETWORK
        CachedProvider.PASSIVE -> LocationRiskCopyKey.PROVIDER_PASSIVE
    }

    private fun ageKey(age: CacheAge): LocationRiskCopyKey = when (age) {
        CacheAge.RECENT -> LocationRiskCopyKey.AGE_RECENT
        CacheAge.STALE -> LocationRiskCopyKey.AGE_STALE
        CacheAge.FUTURE -> LocationRiskCopyKey.AGE_FUTURE
        CacheAge.UNKNOWN -> LocationRiskCopyKey.AGE_UNKNOWN
    }

    private fun com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskCardCopy.section(
        key: LocationRiskSectionKey,
    ): LocationRiskSectionCopy = sections.single { it.key == key }
}
