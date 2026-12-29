package com.eltavine.duckdetector.features.locationrisk.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.locationrisk.domain.CacheAge
import com.eltavine.duckdetector.features.locationrisk.domain.CachedProvider
import com.eltavine.duckdetector.features.locationrisk.domain.LocationContract
import com.eltavine.duckdetector.features.locationrisk.domain.LocationFailure
import com.eltavine.duckdetector.features.locationrisk.domain.LocationPermission
import com.eltavine.duckdetector.features.locationrisk.domain.LocationState
import com.eltavine.duckdetector.features.locationrisk.presentation.copy.LocationRiskCopyKey
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskDetailRowCopy

internal fun message(key: LocationRiskCopyKey, vararg args: TextArg): UiText.Message =
    UiText.Message(key, args.toList())

internal fun locationStateText(state: LocationState): UiText = message(
    when (state) {
        LocationState.OBSERVED -> LocationRiskCopyKey.STATE_OBSERVED
        LocationState.NOT_OBSERVED -> LocationRiskCopyKey.STATE_NOT_OBSERVED
        LocationState.UNAVAILABLE -> LocationRiskCopyKey.STATE_UNAVAILABLE
        LocationState.PERMISSION_LIMITED -> LocationRiskCopyKey.STATE_PERMISSION_LIMITED
        LocationState.UNSUPPORTED -> LocationRiskCopyKey.STATE_UNSUPPORTED
        LocationState.INCONCLUSIVE -> LocationRiskCopyKey.STATE_INCONCLUSIVE
    },
)

internal fun contractLabel(contract: LocationContract): UiText = message(
    when (contract) {
        LocationContract.VALUES -> LocationRiskCopyKey.LABEL_CONTRACT_VALUES
        LocationContract.OPTIONAL_FIELDS -> LocationRiskCopyKey.LABEL_CONTRACT_OPTIONAL_FIELDS
        LocationContract.RESET -> LocationRiskCopyKey.LABEL_CONTRACT_RESET
        LocationContract.MOCK_FLAG -> LocationRiskCopyKey.LABEL_CONTRACT_MOCK_FLAG
    },
)

private fun failureText(failure: LocationFailure): UiText = message(
    when (failure) {
        LocationFailure.ACCESS_DENIED -> LocationRiskCopyKey.DETAIL_FAILURE_ACCESS_DENIED
        LocationFailure.PLATFORM_FAILURE -> LocationRiskCopyKey.DETAIL_FAILURE_PLATFORM
        LocationFailure.PROVIDER_ABSENT -> LocationRiskCopyKey.DETAIL_FAILURE_PROVIDER_ABSENT
        LocationFailure.NO_CACHE -> LocationRiskCopyKey.DETAIL_FAILURE_NO_CACHE
        LocationFailure.DISABLED_BY_USER -> LocationRiskCopyKey.DETAIL_FAILURE_DISABLED_BY_USER
    },
)

internal fun permissionText(permission: LocationPermission): UiText = message(
    when (permission) {
        LocationPermission.NONE -> LocationRiskCopyKey.PERMISSION_NONE
        LocationPermission.APPROXIMATE -> LocationRiskCopyKey.PERMISSION_APPROXIMATE
        LocationPermission.PRECISE -> LocationRiskCopyKey.PERMISSION_PRECISE
    },
)

internal fun switchText(enabled: Boolean?): UiText = message(
    when (enabled) {
        true -> LocationRiskCopyKey.SWITCH_ON
        false -> LocationRiskCopyKey.SWITCH_OFF
        null -> LocationRiskCopyKey.SWITCH_UNKNOWN
    },
)

internal fun ageText(age: CacheAge): UiText = message(
    when (age) {
        CacheAge.RECENT -> LocationRiskCopyKey.AGE_RECENT
        CacheAge.STALE -> LocationRiskCopyKey.AGE_STALE
        CacheAge.FUTURE -> LocationRiskCopyKey.AGE_FUTURE
        CacheAge.UNKNOWN -> LocationRiskCopyKey.AGE_UNKNOWN
    },
)

internal fun providerText(provider: CachedProvider): UiText = message(
    when (provider) {
        CachedProvider.GPS -> LocationRiskCopyKey.PROVIDER_GPS
        CachedProvider.NETWORK -> LocationRiskCopyKey.PROVIDER_NETWORK
        CachedProvider.PASSIVE -> LocationRiskCopyKey.PROVIDER_PASSIVE
    },
)

/** A leading-space separator followed by another resolved message, or an empty raw suffix. */
internal fun suffix(text: UiText?): TextArg = text
    ?.let { TextArg.Nested(message(LocationRiskCopyKey.DETAIL_SPACE_PREFIX, TextArg.Nested(it))) }
    ?: TextArg.Literal("")

internal fun failureSuffix(failure: LocationFailure?): TextArg = suffix(failure?.let(::failureText))

internal fun rowStatus(warning: Boolean, failure: LocationFailure?): DetectorStatus =
    if (warning) {
        DetectorStatus.warning()
    } else {
        DetectorStatus.info(
            if (failure == LocationFailure.PLATFORM_FAILURE) InfoKind.ERROR else InfoKind.SUPPORT,
        )
    }

internal fun detailRow(
    label: UiText,
    state: LocationState,
    detail: UiText,
    warning: Boolean = false,
    failure: LocationFailure? = null,
): LocationRiskDetailRowCopy = LocationRiskDetailRowCopy(
    label = label,
    value = locationStateText(state),
    status = rowStatus(warning, failure),
    detail = detail,
)
