package com.eltavine.duckdetector.features.locationrisk.presentation

import com.eltavine.duckdetector.features.locationrisk.domain.LocationFailure
import com.eltavine.duckdetector.features.locationrisk.domain.LocationContract
import com.eltavine.duckdetector.features.locationrisk.domain.LocationPermission
import com.eltavine.duckdetector.features.locationrisk.domain.LocationRiskReport
import com.eltavine.duckdetector.features.locationrisk.domain.LocationRiskStage
import com.eltavine.duckdetector.features.locationrisk.domain.LocationState
import com.eltavine.duckdetector.features.locationrisk.presentation.copy.LocationRiskCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LocationRiskCardCopyReachabilityTest {
    @Test fun everyCopyKeyIsReachableThroughTypedMapperBranches() {
        val reports = buildList {
            add(LocationRiskReport.loading())
            add(LocationRiskReport.failed("raw failure"))
            add(report(stage = LocationRiskStage.FAILED))
            add(report())
            add(report(cache = cached(samples = listOf(sample(mockMarked = true)))))
            add(
                report(
                    contracts = listOf(
                        contract(LocationContract.VALUES, LocationState.NOT_OBSERVED),
                        contract(LocationContract.RESET, LocationState.UNAVAILABLE),
                    ),
                ),
            )
            add(report(contracts = listOf(contract(state = LocationState.NOT_OBSERVED))))
            add(richReport())
            for (permission in LocationPermission.entries) {
                for (enabled in listOf<Boolean?>(null, true, false)) {
                    for (failure in listOf<LocationFailure?>(null) + LocationFailure.entries) {
                        for (sampled in listOf<Long?>(null, 42L)) {
                            add(
                                report(
                                    cache = cached(
                                        permission = permission,
                                        enabled = enabled,
                                        failure = failure,
                                        sampledAt = sampled,
                                        samples = listOf(sample(mockMarked = null)),
                                    ),
                                ),
                            )
                        }
                    }
                }
            }
            for (state in LocationState.entries) {
                for (failure in listOf<LocationFailure?>(null) + LocationFailure.entries) {
                    add(
                        report(
                            installedPackage = installed(
                                state = state,
                                visibility = "raw-visibility-$state",
                                failure = failure,
                            ),
                        ),
                    )
                }
            }
        }
        val keys = mutableSetOf<LocationRiskCopyKey>()
        val literals = mutableListOf<String>()
        for (value in reports) {
            val copy = mappedCopy(value)
            val localKeys = mutableSetOf<LocationRiskCopyKey>()
            val localLiterals = mutableListOf<String>()
            collectCopyText(copy.title, localKeys, localLiterals)
            collectCopyText(copy.subtitle, localKeys, localLiterals)
            collectCopyText(copy.verdict, localKeys, localLiterals)
            collectCopyText(copy.summary, localKeys, localLiterals)
            copy.headerFacts.flatMap { listOf(it.label, it.value, it.detail) }.forEach { collectCopyText(it, localKeys, localLiterals) }
            copy.sections.forEach { section ->
                collectCopyText(section.title, localKeys, localLiterals)
                section.rows.flatMap { listOf(it.label, it.value, it.detail) }.forEach { collectCopyText(it, localKeys, localLiterals) }
            }
            keys += localKeys
            literals += localLiterals
        }
        assertEquals(emptySet<LocationRiskCopyKey>(), LocationRiskCopyKey.entries.toSet() - keys)
        assertEquals(LocationRiskCopyKey.entries.toSet(), keys)
        assertTrue(literals.contains("raw failure"))
        assertTrue(literals.contains("com.vincenthzr.locationspoofer"))
        assertTrue(literals.contains("dcbe6203"))
        assertTrue(literals.contains("VISIBLE_USER_PROFILE: <raw> 权限"))
        assertTrue(literals.contains("LATITUDE, LONGITUDE"))
    }
}
