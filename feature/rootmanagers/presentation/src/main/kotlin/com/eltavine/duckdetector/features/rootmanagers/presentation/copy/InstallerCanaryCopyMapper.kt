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

package com.eltavine.duckdetector.features.rootmanagers.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.rootmanagers.domain.InstallerCanaryDetail
import com.eltavine.duckdetector.features.rootmanagers.domain.InstallerCanaryObservation
import com.eltavine.duckdetector.features.rootmanagers.domain.InstallerCanaryState
import com.eltavine.duckdetector.features.rootmanagers.presentation.installerCanaryDiagnostic
import com.eltavine.duckdetector.features.rootmanagers.presentation.model.RootManagersDetailRowCopy

/** Typed copy for the optional installer-permission probe rows. */
internal fun installerCanaryRowsCopy(observation: InstallerCanaryObservation): List<RootManagersDetailRowCopy> {
    val value = message(
        when (observation.state) {
            InstallerCanaryState.DISABLED -> RootManagersCopyKey.VALUE_DISABLED
            InstallerCanaryState.UNSUPPORTED -> RootManagersCopyKey.VALUE_UNSUPPORTED_PLATFORM
            InstallerCanaryState.UNAVAILABLE -> RootManagersCopyKey.VALUE_UNAVAILABLE
            InstallerCanaryState.USER_ACTION_REQUIRED -> RootManagersCopyKey.VALUE_INSTALLATION_AUTHORIZATION_REQUIRED
            InstallerCanaryState.THROTTLED -> RootManagersCopyKey.VALUE_RATE_LIMITED
            InstallerCanaryState.TIMED_OUT -> RootManagersCopyKey.VALUE_TIMED_OUT
            InstallerCanaryState.INCONCLUSIVE -> RootManagersCopyKey.VALUE_INCONCLUSIVE
            InstallerCanaryState.UNEXPECTED_SUCCESS ->
                RootManagersCopyKey.VALUE_UNEXPECTED_SUCCESS_EXPERIMENT_DISABLED
            InstallerCanaryState.PERMISSION_OWNER_OBSERVED -> RootManagersCopyKey.VALUE_PERMISSION_OWNER_OBSERVED
            InstallerCanaryState.PERMISSION_NOT_OBSERVED ->
                RootManagersCopyKey.VALUE_PERMISSION_CONFLICT_NOT_OBSERVED
        },
    )
    val diagnostic = installerCanaryDiagnostic(observation)
    val status = DetectorStatus.info(
        if (observation.state == InstallerCanaryState.UNEXPECTED_SUCCESS) InfoKind.ERROR else InfoKind.SUPPORT,
    )
    return buildList {
        add(
            RootManagersDetailRowCopy(
                label = message(RootManagersCopyKey.LABEL_INSTALLER_PERMISSION_PROBE),
                value = value,
                status = status,
                detail = detailCopy(observation.detail, observation.detailKind),
                hiddenCopyText = diagnostic,
            ),
        )
        observation.ownerPackageName?.let { owner ->
            add(
                RootManagersDetailRowCopy(
                    label = message(RootManagersCopyKey.LABEL_CANDIDATE_PERMISSION_OWNER),
                    value = UiText.Literal(owner),
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                    detail = message(RootManagersCopyKey.DETAIL_IDENTITY_UNVERIFIED),
                    hiddenCopyText = diagnostic,
                ),
            )
            val coordinates = observation.locations.joinToString("; ") { "user ${it.userId} · UID ${it.uid}" }
            add(
                RootManagersDetailRowCopy(
                    label = message(RootManagersCopyKey.LABEL_OWNER_DIRECTORY_COORDINATES),
                    value = if (coordinates.isEmpty()) {
                        message(RootManagersCopyKey.VALUE_NOT_OBSERVABLE)
                    } else {
                        UiText.Literal(coordinates)
                    },
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                    detail = message(RootManagersCopyKey.DETAIL_USER_IDS_SEARCHED),
                    hiddenCopyText = diagnostic,
                ),
            )
        }
    }
}

private fun detailCopy(detail: String?, kind: InstallerCanaryDetail?): UiText? {
    if (detail == null) return null
    val typed = kind?.takeIf { candidate -> candidate.canonicalEnglish() == detail }
    return when (typed) {
        null, is InstallerCanaryDetail.Raw -> UiText.Literal(detail)
        InstallerCanaryDetail.ResearchedPlatformRange -> message(
            RootManagersCopyKey.CANARY_DETAIL_RESEARCHED_PLATFORM_RANGE,
        )
        InstallerCanaryDetail.HostSignedAssetMissing -> message(
            RootManagersCopyKey.CANARY_DETAIL_HOST_SIGNED_ASSET_MISSING,
        )
        InstallerCanaryDetail.UpdatePackagesPermissionMissing -> message(
            RootManagersCopyKey.CANARY_DETAIL_UPDATE_PACKAGES_PERMISSION_MISSING,
        )
        InstallerCanaryDetail.SourceInstallAuthorizationUnavailable -> message(
            RootManagersCopyKey.CANARY_DETAIL_SOURCE_INSTALL_AUTHORIZATION_UNAVAILABLE,
        )
        InstallerCanaryDetail.AnotherProbeOwnsSession -> message(
            RootManagersCopyKey.CANARY_DETAIL_ANOTHER_PROBE_OWNS_SESSION,
        )
        is InstallerCanaryDetail.RateLimitCooldown -> message(
            RootManagersCopyKey.CANARY_DETAIL_RATE_LIMIT_COOLDOWN,
            countArg(typed.seconds),
        )
        InstallerCanaryDetail.UnexpectedInstallationSuccess -> message(
            RootManagersCopyKey.CANARY_DETAIL_UNEXPECTED_INSTALLATION_SUCCESS,
        )
        is InstallerCanaryDetail.InstallerStatus -> message(
            RootManagersCopyKey.CANARY_DETAIL_INSTALLER_STATUS,
            countArg(typed.publicStatus),
            typed.legacyStatus?.let(::countArg)
                ?: TextArg.Nested(message(RootManagersCopyKey.VALUE_UNAVAILABLE)),
        )
        InstallerCanaryDetail.CallbackTimedOut -> message(
            RootManagersCopyKey.CANARY_DETAIL_CALLBACK_TIMED_OUT,
        )
    }
}
