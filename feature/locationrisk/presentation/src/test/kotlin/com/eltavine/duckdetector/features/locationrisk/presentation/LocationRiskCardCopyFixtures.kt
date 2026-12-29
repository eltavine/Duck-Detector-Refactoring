package com.eltavine.duckdetector.features.locationrisk.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.locationrisk.domain.CacheAge
import com.eltavine.duckdetector.features.locationrisk.domain.CachedLocationCheck
import com.eltavine.duckdetector.features.locationrisk.domain.CachedLocationContext
import com.eltavine.duckdetector.features.locationrisk.domain.CachedProvider
import com.eltavine.duckdetector.features.locationrisk.domain.LocationContract
import com.eltavine.duckdetector.features.locationrisk.domain.LocationContractCheck
import com.eltavine.duckdetector.features.locationrisk.domain.LocationFailure
import com.eltavine.duckdetector.features.locationrisk.domain.LocationField
import com.eltavine.duckdetector.features.locationrisk.domain.LocationPackageContext
import com.eltavine.duckdetector.features.locationrisk.domain.LocationPermission
import com.eltavine.duckdetector.features.locationrisk.domain.LocationRiskReport
import com.eltavine.duckdetector.features.locationrisk.domain.LocationRiskStage
import com.eltavine.duckdetector.features.locationrisk.domain.LocationState
import com.eltavine.duckdetector.features.locationrisk.presentation.copy.LocationRiskCopyKey
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskCardCopy
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskHeaderFact

internal fun mappedCopy(report: LocationRiskReport): LocationRiskCardCopy =
    LocationRiskCardCopyMapper().map(report)

internal fun missingValue(key: LocationRiskCopyKey): TextArg = TextArg.Nested(message(key))

internal fun failureArg(failure: LocationFailure?): TextArg {
    val key = when (failure) {
        null -> return TextArg.Literal("")
        LocationFailure.ACCESS_DENIED -> LocationRiskCopyKey.DETAIL_FAILURE_ACCESS_DENIED
        LocationFailure.PLATFORM_FAILURE -> LocationRiskCopyKey.DETAIL_FAILURE_PLATFORM
        LocationFailure.PROVIDER_ABSENT -> LocationRiskCopyKey.DETAIL_FAILURE_PROVIDER_ABSENT
        LocationFailure.NO_CACHE -> LocationRiskCopyKey.DETAIL_FAILURE_NO_CACHE
        LocationFailure.DISABLED_BY_USER -> LocationRiskCopyKey.DETAIL_FAILURE_DISABLED_BY_USER
    }
    return TextArg.Nested(
        message(LocationRiskCopyKey.DETAIL_SPACE_PREFIX, TextArg.Nested(message(key))),
    )
}

internal fun contract(
    contract: LocationContract = LocationContract.VALUES,
    state: LocationState = LocationState.NOT_OBSERVED,
    mismatches: Set<LocationField> = emptySet(),
    failure: LocationFailure? = null,
): LocationContractCheck = LocationContractCheck(contract, state, mismatches, failure)

internal fun sample(
    provider: CachedProvider = CachedProvider.GPS,
    state: LocationState = LocationState.OBSERVED,
    mockMarked: Boolean? = null,
    age: CacheAge = CacheAge.RECENT,
    failure: LocationFailure? = null,
    ageFailure: LocationFailure? = null,
): CachedLocationCheck = CachedLocationCheck(provider, state, mockMarked, age, failure, ageFailure)

internal fun cached(
    state: LocationState = LocationState.OBSERVED,
    permission: LocationPermission = LocationPermission.NONE,
    enabled: Boolean? = null,
    samples: List<CachedLocationCheck> = emptyList(),
    sampledAt: Long? = null,
    failure: LocationFailure? = null,
): CachedLocationContext = CachedLocationContext(state, permission, enabled, samples, sampledAt, failure)

internal fun installed(
    state: LocationState = LocationState.UNAVAILABLE,
    visibility: String = "UNKNOWN",
    failure: LocationFailure? = null,
): LocationPackageContext = LocationPackageContext(state, visibility, failure)

internal fun report(
    stage: LocationRiskStage = LocationRiskStage.READY,
    contracts: List<LocationContractCheck> = emptyList(),
    cache: CachedLocationContext? = null,
    installedPackage: LocationPackageContext? = null,
    errorMessage: String? = null,
): LocationRiskReport = LocationRiskReport(stage, contracts, cache, installedPackage, errorMessage)

internal fun richReport(): LocationRiskReport = report(
    contracts = buildList {
        LocationContract.entries.forEachIndexed { contractIndex, contract ->
            LocationState.entries.forEachIndexed { stateIndex, state ->
                val mismatch = if (state == LocationState.OBSERVED) {
                    setOf(LocationField.LATITUDE, LocationField.LONGITUDE)
                } else if (contractIndex == 1 && stateIndex == 2) {
                    setOf(LocationField.ACCURACY)
                } else {
                    emptySet()
                }
                add(
                    contract(
                        contract = contract,
                        state = state,
                        mismatches = mismatch,
                        failure = LocationFailure.entries[(contractIndex + stateIndex) % LocationFailure.entries.size],
                    ),
                )
            }
        }
        add(contract(state = LocationState.UNAVAILABLE, failure = LocationFailure.DISABLED_BY_USER))
    },
    cache = cached(
        state = LocationState.OBSERVED,
        permission = LocationPermission.PRECISE,
        enabled = true,
        sampledAt = 1_234_567L,
        failure = LocationFailure.NO_CACHE,
        samples = buildList {
            CachedProvider.entries.forEachIndexed { providerIndex, provider ->
                CacheAge.entries.forEachIndexed { ageIndex, age ->
                    LocationState.entries.forEachIndexed { stateIndex, state ->
                        val failure = LocationFailure.entries[(providerIndex + ageIndex + stateIndex) % LocationFailure.entries.size]
                        val ageFailure = if ((providerIndex + ageIndex) % 2 == 0) failure else null
                        add(
                            sample(
                                provider = provider,
                                state = state,
                                mockMarked = when (stateIndex % 3) {
                                    0 -> true
                                    1 -> false
                                    else -> null
                                },
                                age = age,
                                failure = failure,
                                ageFailure = ageFailure,
                            ),
                        )
                    }
                }
            }
        },
    ),
    installedPackage = installed(
        state = LocationState.OBSERVED,
        visibility = "VISIBLE_USER_PROFILE: <raw> 权限",
        failure = LocationFailure.PLATFORM_FAILURE,
    ),
)

internal fun LocationRiskCardCopy.header(fact: LocationRiskHeaderFact) =
    headerFacts.single { it.fact == fact }

internal fun collectCopyText(text: UiText, keys: MutableSet<LocationRiskCopyKey>, literals: MutableList<String>) {
    when (text) {
        is UiText.Literal -> literals.add(text.value)
        is UiText.Message -> {
            keys.add(text.key as LocationRiskCopyKey)
            text.args.forEach { collectArgText(it, keys, literals) }
        }
        is UiText.Plural -> {
            keys.add(text.key as LocationRiskCopyKey)
            text.args.forEach { collectArgText(it, keys, literals) }
        }
    }
}

private fun collectArgText(arg: TextArg, keys: MutableSet<LocationRiskCopyKey>, literals: MutableList<String>) {
    when (arg) {
        is TextArg.Literal -> literals.add(arg.value)
        is TextArg.Count -> Unit
        is TextArg.Nested -> collectCopyText(arg.text, keys, literals)
    }
}

internal fun collectCopyKeys(copy: LocationRiskCardCopy): Set<LocationRiskCopyKey> = buildSet {
    val literals = mutableListOf<String>()
    listOf(copy.title, copy.subtitle, copy.verdict, copy.summary).forEach { collectCopyText(it, this, literals) }
    copy.headerFacts.forEach {
        listOf(it.label, it.value, it.detail).forEach { text -> collectCopyText(text, this, literals) }
    }
    copy.sections.forEach { section ->
        collectCopyText(section.title, this, literals)
        section.rows.forEach { row ->
            listOf(row.label, row.value, row.detail).forEach { text -> collectCopyText(text, this, literals) }
        }
    }
}
