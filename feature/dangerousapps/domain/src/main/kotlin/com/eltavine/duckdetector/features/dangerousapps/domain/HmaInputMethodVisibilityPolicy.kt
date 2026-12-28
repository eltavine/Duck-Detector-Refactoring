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

package com.eltavine.duckdetector.features.dangerousapps.domain

data class HmaInputMethodSelection(val componentName: String, val packageName: String)

data class HmaInputMethodFailure(val permissionDenied: Boolean, val detail: String)

data class HmaInputMethodVisibilityObservation(
    val selected: HmaInputMethodSelection?,
    val registeredPackages: Set<String>? = null,
    val packageInfoOutcome: HmaCallOutcome? = null,
    val selectedAfter: HmaInputMethodSelection? = null,
    val registeredPackagesAfter: Set<String>? = null,
    val failure: HmaInputMethodFailure? = null,
)

object HmaInputMethodVisibilityPolicy {
    fun evaluate(
        visibility: DangerousPackageVisibility,
        observation: HmaInputMethodVisibilityObservation? = null,
    ): HmaBehaviorCheck {
        if (visibility == DangerousPackageVisibility.RESTRICTED) return result(
            HmaCheckState.PERMISSION_LIMITED, HmaInputMethodDetail.Restricted)
        if (visibility != DangerousPackageVisibility.FULL) return result(
            HmaCheckState.UNAVAILABLE, HmaInputMethodDetail.VisibilityUnknown)
        if (observation == null) return result(HmaCheckState.UNAVAILABLE,
            HmaInputMethodDetail.NotCollected)
        observation.failure?.let { failure ->
            return result(
                if (failure.permissionDenied) HmaCheckState.PERMISSION_LIMITED else HmaCheckState.UNAVAILABLE,
                HmaInputMethodDetail.ComparisonUnavailable(failure.detail))
        }
        val selected = observation.selected ?: return result(
            HmaCheckState.INCONCLUSIVE, HmaInputMethodDetail.NoSelection)
        val registered = observation.registeredPackages ?: return result(HmaCheckState.UNAVAILABLE,
            HmaInputMethodDetail.RegistryNotCollected)
        if (selected.packageName !in registered) return result(HmaCheckState.INCONCLUSIVE,
            HmaInputMethodDetail.SelectedNotRegistered(selected.componentName))
        return when (val outcome = observation.packageInfoOutcome) {
            HmaCallOutcome.RETURNED -> result(HmaCheckState.CONSISTENT,
                HmaInputMethodDetail.RegisteredAndVisible(selected.componentName))
            HmaCallOutcome.NAME_NOT_FOUND -> missingPackage(observation, selected)
            HmaCallOutcome.SECURITY_EXCEPTION -> result(HmaCheckState.PERMISSION_LIMITED,
                HmaInputMethodDetail.QueryDenied)
            HmaCallOutcome.FAILED, HmaCallOutcome.UNAVAILABLE, null -> result(HmaCheckState.UNAVAILABLE,
                HmaInputMethodDetail.QueryIncomplete(outcome))
        }
    }

    private fun missingPackage(
        observation: HmaInputMethodVisibilityObservation,
        selected: HmaInputMethodSelection,
    ): HmaBehaviorCheck {
        if (observation.selectedAfter != selected) return result(HmaCheckState.INCONCLUSIVE,
            HmaInputMethodDetail.ChangedOrUnconfirmed)
        val registeredAfter = observation.registeredPackagesAfter ?: return result(HmaCheckState.UNAVAILABLE,
            HmaInputMethodDetail.RecheckNotCollected)
        if (selected.packageName !in registeredAfter) return result(HmaCheckState.INCONCLUSIVE,
            HmaInputMethodDetail.PackageNoLongerRegistered)
        return result(HmaCheckState.INCONSISTENT,
            HmaInputMethodDetail.RemainsRegisteredMissingPackage(selected.componentName, selected.packageName),
            packages = listOf(selected.packageName))
    }

    private fun result(
        state: HmaCheckState,
        explanation: HmaInputMethodDetail,
        packages: List<String> = emptyList(),
    ) = HmaBehaviorCheck(
        HmaCheckKind.INPUT_METHOD_PACKAGE_VISIBILITY,
        state,
        explanation.english(),
        packages = packages,
        explanation = explanation,
    )
}
