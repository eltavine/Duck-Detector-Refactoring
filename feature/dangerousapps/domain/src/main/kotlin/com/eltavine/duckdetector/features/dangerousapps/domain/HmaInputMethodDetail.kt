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

sealed interface HmaInputMethodDetail : HmaBehaviorDetail {
    data object Restricted : HmaInputMethodDetail {
        override fun english(): String =
            "Full package visibility is required to compare the current default input method."
    }

    data object VisibilityUnknown : HmaInputMethodDetail {
        override fun english(): String =
            "Package visibility is unknown; the current default input method comparison was not evaluated."
    }

    data object NotCollected : HmaInputMethodDetail {
        override fun english(): String = "Current default input method sources were not collected."
    }

    data class ComparisonUnavailable(val failureDetail: String) : HmaInputMethodDetail {
        override fun english(): String =
            "Current default input method comparison unavailable: $failureDetail."
    }

    data object NoSelection : HmaInputMethodDetail {
        override fun english(): String = "No current default input method was selected."
    }

    data object RegistryNotCollected : HmaInputMethodDetail {
        override fun english(): String = "The current user's input method registry was not collected."
    }

    data class SelectedNotRegistered(val componentName: String) : HmaInputMethodDetail {
        override fun english(): String =
            "Selected input method $componentName was not present in the current user's input method registry."
    }

    data class RegisteredAndVisible(val componentName: String) : HmaInputMethodDetail {
        override fun english(): String =
            "Current default input method $componentName is registered and its package is visible to getPackageInfo."
    }

    data object QueryDenied : HmaInputMethodDetail {
        override fun english(): String =
            "PackageManager denied the current default input method package query."
    }

    data class QueryIncomplete(val outcome: HmaCallOutcome?) : HmaInputMethodDetail {
        override fun english(): String =
            "Current default input method package query did not complete: ${outcome ?: "not collected"}."
    }

    data object ChangedOrUnconfirmed : HmaInputMethodDetail {
        override fun english(): String =
            "The default input method changed or was not confirmed after the package query; no visibility mismatch is attributed."
    }

    data object RecheckNotCollected : HmaInputMethodDetail {
        override fun english(): String =
            "The input method registration recheck was not collected after the package query."
    }

    data object PackageNoLongerRegistered : HmaInputMethodDetail {
        override fun english(): String =
            "The default input method package was no longer registered after the package query."
    }

    data class RemainsRegisteredMissingPackage(
        val componentName: String,
        val packageName: String,
    ) : HmaInputMethodDetail {
        override fun english(): String =
            "Current default input method $componentName remained registered before and after " +
                "getPackageInfo returned NameNotFoundException for $packageName."
    }
}
