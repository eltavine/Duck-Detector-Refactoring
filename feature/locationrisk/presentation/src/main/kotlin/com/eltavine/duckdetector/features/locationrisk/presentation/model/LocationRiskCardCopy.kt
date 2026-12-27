package com.eltavine.duckdetector.features.locationrisk.presentation.model

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus

enum class LocationRiskHeaderFact {
    LOCAL_CONTRACTS,
    CACHED_MOCK_MARKS,
    REFERENCE_PACKAGE,
    CACHE_ACCESS,
}

enum class LocationRiskSectionKey(val id: String) {
    CONTRACTS("contracts"),
    CACHE("cache"),
    PACKAGE("package"),
    SCOPE("scope"),
}

/** Localizable copy for the card, kept separate from canonical English report fields. */
data class LocationRiskCardCopy(
    val title: UiText,
    val subtitle: UiText,
    val verdict: UiText,
    val summary: UiText,
    val headerFacts: List<LocationRiskHeaderFactCopy>,
    val sections: List<LocationRiskSectionCopy>,
)

data class LocationRiskHeaderFactCopy(
    val fact: LocationRiskHeaderFact,
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: UiText,
)

data class LocationRiskDetailRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: UiText,
)

data class LocationRiskSectionCopy(
    val key: LocationRiskSectionKey,
    val title: UiText,
    val rows: List<LocationRiskDetailRowCopy>,
)
