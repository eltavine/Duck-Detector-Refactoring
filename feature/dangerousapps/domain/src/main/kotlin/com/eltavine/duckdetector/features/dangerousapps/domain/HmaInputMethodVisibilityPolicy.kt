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
            HmaCheckState.PERMISSION_LIMITED, "Full package visibility is required to compare the current default input method.")
        if (visibility != DangerousPackageVisibility.FULL) return result(
            HmaCheckState.UNAVAILABLE, "Package visibility is unknown; the current default input method comparison was not evaluated.")
        if (observation == null) return result(HmaCheckState.UNAVAILABLE,
            "Current default input method sources were not collected.")
        observation.failure?.let { failure ->
            return result(
                if (failure.permissionDenied) HmaCheckState.PERMISSION_LIMITED else HmaCheckState.UNAVAILABLE,
                "Current default input method comparison unavailable: ${failure.detail}.")
        }
        val selected = observation.selected ?: return result(
            HmaCheckState.INCONCLUSIVE, "No current default input method was selected.")
        val registered = observation.registeredPackages ?: return result(HmaCheckState.UNAVAILABLE,
            "The current user's input method registry was not collected.")
        if (selected.packageName !in registered) return result(HmaCheckState.INCONCLUSIVE,
            "Selected input method ${selected.componentName} was not present in the current user's input method registry.")
        return when (val outcome = observation.packageInfoOutcome) {
            HmaCallOutcome.RETURNED -> result(HmaCheckState.CONSISTENT,
                "Current default input method ${selected.componentName} is registered and its package is visible to getPackageInfo.")
            HmaCallOutcome.NAME_NOT_FOUND -> missingPackage(observation, selected)
            HmaCallOutcome.SECURITY_EXCEPTION -> result(HmaCheckState.PERMISSION_LIMITED,
                "PackageManager denied the current default input method package query.")
            HmaCallOutcome.FAILED, HmaCallOutcome.UNAVAILABLE, null -> result(HmaCheckState.UNAVAILABLE,
                "Current default input method package query did not complete: ${outcome ?: "not collected"}.")
        }
    }

    private fun missingPackage(
        observation: HmaInputMethodVisibilityObservation,
        selected: HmaInputMethodSelection,
    ): HmaBehaviorCheck {
        if (observation.selectedAfter != selected) return result(HmaCheckState.INCONCLUSIVE,
            "The default input method changed or was not confirmed after the package query; no visibility mismatch is attributed.")
        val registeredAfter = observation.registeredPackagesAfter ?: return result(HmaCheckState.UNAVAILABLE,
            "The input method registration recheck was not collected after the package query.")
        if (selected.packageName !in registeredAfter) return result(HmaCheckState.INCONCLUSIVE,
            "The default input method package was no longer registered after the package query.")
        return result(HmaCheckState.INCONSISTENT,
            "Current default input method ${selected.componentName} remained registered before and after " +
                "getPackageInfo returned NameNotFoundException for ${selected.packageName}.",
            packages = listOf(selected.packageName))
    }

    private fun result(state: HmaCheckState, detail: String, packages: List<String> = emptyList()) =
        HmaBehaviorCheck(HmaCheckKind.INPUT_METHOD_PACKAGE_VISIBILITY, state, detail, packages = packages)
}
