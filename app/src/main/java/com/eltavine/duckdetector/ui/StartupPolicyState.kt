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

package com.eltavine.duckdetector.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.platform.LocalContext
import com.eltavine.duckdetector.core.detector.ConsentDecision
import com.eltavine.duckdetector.core.detector.ConsentId
import com.eltavine.duckdetector.notifications.ScanNotificationPermissionState
import com.eltavine.duckdetector.notifications.preferences.ScanNotificationPrefs
import com.eltavine.duckdetector.notifications.preferences.ScanNotificationPrefsStore
import com.eltavine.duckdetector.packagevisibility.preferences.PackageVisibilityReviewStore
import com.eltavine.duckdetector.sdk.DuckDetector
import com.eltavine.duckdetector.sdk.PackageVisibility
import com.eltavine.duckdetector.startup.StartupPolicyReviewStore
import com.eltavine.duckdetector.startup.legal.AgreementAcceptancePrefs
import com.eltavine.duckdetector.startup.legal.AgreementAcceptanceStore
import com.eltavine.duckdetector.ui.shell.StartupGateState
import com.eltavine.duckdetector.ui.shell.combineConsentDecisions
import com.eltavine.duckdetector.ui.shell.resolveStartupGateState
import com.eltavine.duckdetector.ui.shell.shouldCreateDetectorViewModels
import com.eltavine.duckdetector.ui.shell.shouldShowInitialConfiguration

internal data class StartupPolicyState(
    val agreement: AgreementAcceptancePrefs?,
    val reviewCompleted: Boolean? = null,
    val consentDecisions: Map<ConsentId, ConsentDecision>? = null,
    val notificationPrefs: ScanNotificationPrefs? = null,
    val packageVisibility: PackageVisibility? = null,
    val packageVisibilityReviewAcknowledged: Boolean = false,
    val gateState: StartupGateState = StartupGateState.LOADING,
) {
    val agreementAccepted get() = agreement?.accepted == true
    val isLoading get() = agreement == null || (agreementAccepted && reviewCompleted == null)
    val showInitialConfiguration get() = shouldShowInitialConfiguration(reviewCompleted, gateState)

    // Creating the shell starts detector sessions, so the first review must be confirmed.
    val ready get() = agreementAccepted && reviewCompleted == true && shouldCreateDetectorViewModels(gateState)
}

@Composable
internal fun rememberStartupPolicyState(
    agreementStore: AgreementAcceptanceStore,
    reviewStore: StartupPolicyReviewStore,
    notificationStore: ScanNotificationPrefsStore,
    visibilityReviewStore: PackageVisibilityReviewStore,
    notificationPermissionState: ScanNotificationPermissionState,
): StartupPolicyState {
    val agreement by agreementStore.prefs.collectAsState(initial = null)
    if (agreement?.accepted != true) return StartupPolicyState(agreement)

    val appContext = LocalContext.current.applicationContext
    val review by reviewStore.prefs.collectAsState(initial = null)
    val notificationPrefs by notificationStore.prefs.collectAsState(initial = null)
    val visibilityReview by visibilityReviewStore.prefs.collectAsState(initial = null)
    val consentDecisions by produceState<Map<ConsentId, ConsentDecision>?>(null, appContext) {
        combineConsentDecisions(
            DetectorFeatures.consentCards.associate { it.consent.id to it.consent.decisions(appContext) },
        ).collect { decisions ->
            value = decisions
        }
    }
    val visibility by produceState<PackageVisibility?>(null, appContext) {
        value = DuckDetector.packageVisibility(appContext)
    }
    val acknowledged = visibilityReview?.restrictedInventoryAcknowledged == true
    return StartupPolicyState(
        agreement = agreement,
        reviewCompleted = review?.completed,
        consentDecisions = consentDecisions,
        notificationPrefs = notificationPrefs,
        packageVisibility = visibility,
        packageVisibilityReviewAcknowledged = acknowledged,
        gateState = resolveStartupGateState(
            consentDecisionsLoaded = consentDecisions != null,
            notificationPrefs = notificationPrefs,
            notificationPermissionState = notificationPermissionState,
            packageVisibilityLoaded = visibility != null && visibilityReview != null,
            packageVisibility = visibility?.scope ?: PackageVisibility.Scope.UNKNOWN,
            packageVisibilityReviewAcknowledged = acknowledged,
        ),
    )
}
