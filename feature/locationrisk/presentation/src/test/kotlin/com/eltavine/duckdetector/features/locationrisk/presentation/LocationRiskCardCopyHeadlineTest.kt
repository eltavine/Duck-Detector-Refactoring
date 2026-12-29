package com.eltavine.duckdetector.features.locationrisk.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.locationrisk.domain.CacheAge
import com.eltavine.duckdetector.features.locationrisk.domain.CachedProvider
import com.eltavine.duckdetector.features.locationrisk.domain.LocationContract
import com.eltavine.duckdetector.features.locationrisk.domain.LocationFailure
import com.eltavine.duckdetector.features.locationrisk.domain.LocationField
import com.eltavine.duckdetector.features.locationrisk.domain.LocationRiskReport
import com.eltavine.duckdetector.features.locationrisk.domain.LocationRiskStage
import com.eltavine.duckdetector.features.locationrisk.domain.LocationState
import com.eltavine.duckdetector.features.locationrisk.presentation.copy.LocationRiskCopyKey
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskCardCopy
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskHeaderFact
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskHeaderFactCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LocationRiskCardCopyHeadlineTest {
    @Test fun loadingUsesTypedLoadingVerdictAndUnavailableHeaderValues() {
        val copy = mappedCopy(report(stage = LocationRiskStage.LOADING))
        assertEquals(message(LocationRiskCopyKey.TITLE), copy.title)
        assertEquals(message(LocationRiskCopyKey.SUBTITLE), copy.subtitle)
        assertEquals(message(LocationRiskCopyKey.VERDICT_LOADING), copy.verdict)
        assertEquals(message(LocationRiskCopyKey.SUMMARY_WARNING), copy.summary)
        assertTrue(copy.sections.isEmpty())
        assertUnavailableHeader(copy)
    }

    @Test fun failedKeepsRawErrorMessageAsLiteralOrUsesLocalizedFallback() {
        val raw = "Binder failure: <权限> & 原始错误"
        val withMessage = mappedCopy(report(stage = LocationRiskStage.FAILED, errorMessage = raw))
        assertEquals(UiText.Literal(raw), withMessage.summary)
        assertEquals(message(LocationRiskCopyKey.VERDICT_FAILED), withMessage.verdict)
        assertEquals(message(LocationRiskCopyKey.SUBTITLE), withMessage.subtitle)
        assertTrue(withMessage.sections.isEmpty())
        assertUnavailableHeader(withMessage)
        val withoutMessage = mappedCopy(report(stage = LocationRiskStage.FAILED))
        assertEquals(message(LocationRiskCopyKey.SUMMARY_FAILED), withoutMessage.summary)
        assertEquals(message(LocationRiskCopyKey.VERDICT_FAILED), withoutMessage.verdict)
    }

    @Test fun readyEmptyReportIsNotEvaluatedAndBuildsOnlyEmptyTypedSections() {
        val copy = mappedCopy(report())
        assertEquals(message(LocationRiskCopyKey.VERDICT_NOT_EVALUATED), copy.verdict)
        assertEquals(message(LocationRiskCopyKey.SUMMARY_WARNING), copy.summary)
        assertEquals(
            listOf(
                LocationRiskCopyKey.SECTION_CONTRACTS,
                LocationRiskCopyKey.SECTION_CACHE,
                LocationRiskCopyKey.SECTION_PACKAGE,
                LocationRiskCopyKey.SECTION_SCOPE,
            ),
            copy.sections.map { (it.title as UiText.Message).key },
        )
        assertEquals(listOf("contracts", "cache", "package", "scope"), copy.sections.map { it.key.id })
        assertUnavailableHeader(copy)
    }

    @Test fun contractMismatchOutranksMockReferenceAndPartialSignals() {
        val report = report(
            contracts = listOf(
                contract(LocationContract.VALUES, LocationState.OBSERVED, setOf(LocationField.LATITUDE)),
                contract(LocationContract.RESET, LocationState.UNAVAILABLE),
            ),
            cache = cached(samples = listOf(sample(mockMarked = true))),
            installedPackage = installed(state = LocationState.OBSERVED),
        )
        val copy = mappedCopy(report)
        assertEquals(message(LocationRiskCopyKey.VERDICT_CONTRACT_MISMATCH), copy.verdict)
        val header = copy.header(LocationRiskHeaderFact.LOCAL_CONTRACTS)
        assertEquals(message(LocationRiskCopyKey.STATE_OBSERVED), header.value)
        assertEquals(DetectorStatus.warning(), header.status)
    }

    @Test fun observedMockEvidenceOutranksReferenceAndPartialContracts() {
        val copy = mappedCopy(
            report(
                contracts = listOf(
                    contract(LocationContract.VALUES, LocationState.NOT_OBSERVED),
                    contract(LocationContract.RESET, LocationState.UNAVAILABLE),
                ),
                cache = cached(samples = listOf(sample(mockMarked = true))),
                installedPackage = installed(state = LocationState.OBSERVED),
            ),
        )
        assertEquals(message(LocationRiskCopyKey.VERDICT_CACHED_MOCK), copy.verdict)
        assertEquals(message(LocationRiskCopyKey.STATE_OBSERVED), copy.header(LocationRiskHeaderFact.CACHED_MOCK_MARKS).value)
        assertEquals(DetectorStatus.warning(), copy.header(LocationRiskHeaderFact.CACHED_MOCK_MARKS).status)
        assertEquals(DetectorStatus.warning(), copy.header(LocationRiskHeaderFact.REFERENCE_PACKAGE).status)
    }

    @Test fun referencePackageWinsOnlyWhenNoMismatchMockOrLoadingFailureExists() {
        val copy = mappedCopy(
            report(
                contracts = listOf(contract(state = LocationState.NOT_OBSERVED)),
                installedPackage = installed(state = LocationState.OBSERVED),
            ),
        )
        assertEquals(message(LocationRiskCopyKey.VERDICT_REFERENCE_PACKAGE), copy.verdict)
        val reference = copy.header(LocationRiskHeaderFact.REFERENCE_PACKAGE)
        assertEquals(message(LocationRiskCopyKey.STATE_OBSERVED), reference.value)
        assertEquals(DetectorStatus.warning(), reference.status)
    }

    @Test fun partialVerdictRequiresBothPartialStateAndObservedAbsence() {
        val partial = mappedCopy(
            report(
                contracts = listOf(
                    contract(LocationContract.VALUES, LocationState.NOT_OBSERVED),
                    contract(LocationContract.RESET, LocationState.UNAVAILABLE),
                ),
            ),
        )
        assertEquals(message(LocationRiskCopyKey.VERDICT_PARTIAL), partial.verdict)
        val header = partial.header(LocationRiskHeaderFact.LOCAL_CONTRACTS)
        assertEquals(message(LocationRiskCopyKey.STATE_INCONCLUSIVE), header.value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), header.status)
        for (state in listOf(LocationState.UNAVAILABLE, LocationState.PERMISSION_LIMITED, LocationState.INCONCLUSIVE)) {
            val withoutAbsence = mappedCopy(report(contracts = listOf(contract(state = state))))
            assertEquals(message(LocationRiskCopyKey.VERDICT_NOT_EVALUATED), withoutAbsence.verdict)
            assertEquals(message(LocationRiskCopyKey.STATE_INCONCLUSIVE), withoutAbsence.header(LocationRiskHeaderFact.LOCAL_CONTRACTS).value)
        }
    }

    @Test fun absenceWithUnsupportedOnlyIsNoMismatchWhilePermissionLimitedIsPartial() {
        val noMismatch = mappedCopy(
            report(
                contracts = listOf(
                    contract(LocationContract.VALUES, LocationState.NOT_OBSERVED),
                    contract(LocationContract.RESET, LocationState.UNSUPPORTED),
                ),
            ),
        )
        assertEquals(message(LocationRiskCopyKey.VERDICT_NO_MISMATCH), noMismatch.verdict)
        assertEquals(message(LocationRiskCopyKey.STATE_NOT_OBSERVED), noMismatch.header(LocationRiskHeaderFact.LOCAL_CONTRACTS).value)
        val partial = mappedCopy(
            report(
                contracts = listOf(
                    contract(LocationContract.VALUES, LocationState.NOT_OBSERVED),
                    contract(LocationContract.RESET, LocationState.PERMISSION_LIMITED),
                ),
            ),
        )
        assertEquals(message(LocationRiskCopyKey.VERDICT_PARTIAL), partial.verdict)
        assertEquals(message(LocationRiskCopyKey.STATE_INCONCLUSIVE), partial.header(LocationRiskHeaderFact.LOCAL_CONTRACTS).value)
    }

    @Test fun cachedMockHeaderDistinguishesExplicitFalseMixedAndUnknownMarks() {
        val falseOnly = cached(
            samples = listOf(sample(mockMarked = false), sample(provider = CachedProvider.NETWORK, mockMarked = false)),
        )
        val falseHeader = mappedCopy(report(cache = falseOnly, installedPackage = installed(state = LocationState.INCONCLUSIVE)))
        assertEquals(message(LocationRiskCopyKey.STATE_NOT_OBSERVED), falseHeader.header(LocationRiskHeaderFact.CACHED_MOCK_MARKS).value)
        assertEquals(message(LocationRiskCopyKey.STATE_INCONCLUSIVE), falseHeader.header(LocationRiskHeaderFact.REFERENCE_PACKAGE).value)
        val mixed = cached(samples = listOf(sample(mockMarked = false), sample(provider = CachedProvider.PASSIVE, mockMarked = null)))
        val mixedHeader = mappedCopy(report(cache = mixed)).header(LocationRiskHeaderFact.CACHED_MOCK_MARKS)
        assertEquals(message(LocationRiskCopyKey.STATE_INCONCLUSIVE), mixedHeader.value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), mixedHeader.status)
        val unknown = cached(
            samples = listOf(
                sample(state = LocationState.NOT_OBSERVED, mockMarked = true),
                sample(state = LocationState.NOT_OBSERVED, mockMarked = null),
            ),
        )
        assertEquals(
            message(LocationRiskCopyKey.STATE_UNAVAILABLE),
            mappedCopy(report(cache = unknown)).header(LocationRiskHeaderFact.CACHED_MOCK_MARKS).value,
        )
        val unreadable = cached(state = LocationState.PERMISSION_LIMITED, samples = listOf(sample(mockMarked = false)))
        assertEquals(
            message(LocationRiskCopyKey.STATE_PERMISSION_LIMITED),
            mappedCopy(report(cache = unreadable)).header(LocationRiskHeaderFact.CACHED_MOCK_MARKS).value,
        )
    }

    @Test fun cacheHeaderWarningsDoNotComeFromHistoricalMockMarksAlone() {
        val report = report(
            cache = cached(
                state = LocationState.OBSERVED,
                samples = listOf(sample(state = LocationState.OBSERVED, mockMarked = true, age = CacheAge.STALE)),
            ),
        )
        val copy = mappedCopy(report)
        assertEquals(message(LocationRiskCopyKey.STATE_OBSERVED), copy.header(LocationRiskHeaderFact.CACHED_MOCK_MARKS).value)
        assertEquals(DetectorStatus.warning(), copy.header(LocationRiskHeaderFact.CACHED_MOCK_MARKS).status)
        val cacheAccess = copy.header(LocationRiskHeaderFact.CACHE_ACCESS)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), cacheAccess.status)
        assertEquals(message(LocationRiskCopyKey.STATE_OBSERVED), cacheAccess.value)
    }

    @Test fun allHeaderFactsAlwaysCarryTypedLabelDetailAndStatus() {
        val expectedLabel = mapOf(
            LocationRiskHeaderFact.LOCAL_CONTRACTS to LocationRiskCopyKey.LABEL_FACT_LOCAL_CONTRACTS,
            LocationRiskHeaderFact.CACHED_MOCK_MARKS to LocationRiskCopyKey.LABEL_FACT_CACHED_MOCK_MARKS,
            LocationRiskHeaderFact.REFERENCE_PACKAGE to LocationRiskCopyKey.LABEL_FACT_REFERENCE_PACKAGE,
            LocationRiskHeaderFact.CACHE_ACCESS to LocationRiskCopyKey.LABEL_FACT_CACHE_ACCESS,
        )
        val expectedDetail = mapOf(
            LocationRiskHeaderFact.LOCAL_CONTRACTS to LocationRiskCopyKey.DETAIL_CONTRACTS,
            LocationRiskHeaderFact.CACHED_MOCK_MARKS to LocationRiskCopyKey.DETAIL_CACHED_MOCK_MARKS,
            LocationRiskHeaderFact.REFERENCE_PACKAGE to LocationRiskCopyKey.DETAIL_REFERENCE_PACKAGE,
            LocationRiskHeaderFact.CACHE_ACCESS to LocationRiskCopyKey.DETAIL_CACHE_ACCESS,
        )
        val reports = listOf(
            LocationRiskReport.loading(),
            LocationRiskReport.failed("raw failure"),
            report(),
            richReport(),
            report(
                contracts = listOf(contract(LocationContract.MOCK_FLAG, LocationState.OBSERVED, setOf(LocationField.MOCK_FLAG), LocationFailure.PLATFORM_FAILURE)),
                installedPackage = installed(state = LocationState.OBSERVED, failure = LocationFailure.PLATFORM_FAILURE),
            ),
        )
        for (value in reports) {
            val copy = mappedCopy(value)
            assertEquals(LocationRiskHeaderFact.entries, copy.headerFacts.map { it.fact })
            for (fact in copy.headerFacts) {
                assertEquals(message(expectedLabel.getValue(fact.fact)), fact.label)
                assertEquals(message(expectedDetail.getValue(fact.fact)), fact.detail)
                assertTrue(fact.value is UiText.Message)
                assertTrue(
                    fact.status == DetectorStatus.warning() ||
                        fact.status == DetectorStatus.info(InfoKind.SUPPORT),
                )
            }
        }
    }

    private fun assertUnavailableHeader(copy: LocationRiskCardCopy) {
        for (fact in copy.headerFacts) {
            assertEquals(message(LocationRiskCopyKey.STATE_UNAVAILABLE), fact.value)
            assertEquals(DetectorStatus.info(InfoKind.SUPPORT), fact.status)
        }
    }
}
