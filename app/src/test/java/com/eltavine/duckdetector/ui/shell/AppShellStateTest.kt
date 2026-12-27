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

package com.eltavine.duckdetector.ui.shell

import com.eltavine.duckdetector.notifications.ScanNotificationPermissionState
import com.eltavine.duckdetector.notifications.preferences.ScanNotificationPrefs
import com.eltavine.duckdetector.sdk.PackageVisibility
import com.eltavine.duckdetector.startup.legal.AgreementAcceptancePrefs
import com.eltavine.duckdetector.ui.StartupPolicyState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppShellStateTest {

    @Test
    fun `an unreadable agreement returns to the agreement screen after loading`() {
        assertTrue(StartupPolicyState(agreement = null).isLoading)

        val failedRead = StartupPolicyState(agreement = AgreementAcceptancePrefs(accepted = null))
        assertFalse(failedRead.isLoading)
        assertFalse(failedRead.agreementAccepted)
        assertFalse(failedRead.ready)
    }

    @Test
    fun `startup waits for both the first review and the runtime gate`() {
        val accepted = StartupPolicyState(agreement = AgreementAcceptancePrefs(accepted = true))
        assertTrue(accepted.isLoading)

        val setup = accepted.copy(reviewCompleted = false, gateState = StartupGateState.READY)
        assertFalse(setup.isLoading)
        assertTrue(setup.showInitialConfiguration)
        assertFalse(setup.ready)

        val completed = setup.copy(reviewCompleted = true)
        assertTrue(completed.ready)
        assertFalse(completed.showInitialConfiguration)
        assertFalse(completed.copy(gateState = StartupGateState.REQUIRES_POLICY_REVIEW).ready)
    }

    @Test
    fun `initial choices stay hidden while loading and after completion even during permission review`() {
        for (gateState in StartupGateState.entries) {
            assertFalse(shouldShowInitialConfiguration(null, gateState))
            assertFalse(shouldShowInitialConfiguration(true, gateState))
        }
        assertFalse(shouldShowInitialConfiguration(false, StartupGateState.LOADING))
    }

    @Test
    fun `first launch keeps showing configuration after permission review until start is pressed`() {
        assertTrue(shouldShowInitialConfiguration(false, StartupGateState.REQUIRES_POLICY_REVIEW))
        assertTrue(shouldShowInitialConfiguration(false, StartupGateState.READY))
    }

    @Test
    fun `null prefs stay in loading gate`() {
        val gateState = resolveStartupGateState(
            consentDecisionsLoaded = false,
            notificationPrefs = null,
            notificationPermissionState = ScanNotificationPermissionState(
                notificationsGranted = false,
                liveUpdatesSupported = true,
                liveUpdatesGranted = false,
            ),
            packageVisibilityLoaded = false,
            packageVisibility = PackageVisibility.Scope.UNKNOWN,
            packageVisibilityReviewAcknowledged = false,
        )

        assertEquals(StartupGateState.LOADING, gateState)
        assertFalse(shouldCreateDetectorViewModels(gateState))
    }

    @Test
    fun `missing notification permission requires notification decision`() {
        val gateState = resolveStartupGateState(
            consentDecisionsLoaded = true,
            notificationPrefs = ScanNotificationPrefs(
                notificationsPrompted = false,
                liveUpdatesPrompted = false,
            ),
            notificationPermissionState = ScanNotificationPermissionState(
                notificationsGranted = false,
                liveUpdatesSupported = true,
                liveUpdatesGranted = false,
            ),
            packageVisibilityLoaded = true,
            packageVisibility = PackageVisibility.Scope.FULL,
            packageVisibilityReviewAcknowledged = false,
        )

        assertEquals(StartupGateState.REQUIRES_POLICY_REVIEW, gateState)
        assertFalse(shouldCreateDetectorViewModels(gateState))
    }

    @Test
    fun `missing promoted access requires live update decision`() {
        val gateState = resolveStartupGateState(
            consentDecisionsLoaded = true,
            notificationPrefs = ScanNotificationPrefs(
                notificationsPrompted = true,
                liveUpdatesPrompted = false,
            ),
            notificationPermissionState = ScanNotificationPermissionState(
                notificationsGranted = true,
                liveUpdatesSupported = true,
                liveUpdatesGranted = false,
            ),
            packageVisibilityLoaded = true,
            packageVisibility = PackageVisibility.Scope.FULL,
            packageVisibilityReviewAcknowledged = false,
        )

        assertEquals(StartupGateState.REQUIRES_POLICY_REVIEW, gateState)
        assertFalse(shouldCreateDetectorViewModels(gateState))
    }

    @Test
    fun `detector consents do not block detector creation once their decisions load`() {
        val gateState = resolveStartupGateState(
            consentDecisionsLoaded = true,
            notificationPrefs = ScanNotificationPrefs(
                notificationsPrompted = true,
                liveUpdatesPrompted = true,
            ),
            notificationPermissionState = ScanNotificationPermissionState(
                notificationsGranted = true,
                liveUpdatesSupported = true,
                liveUpdatesGranted = true,
            ),
            packageVisibilityLoaded = true,
            packageVisibility = PackageVisibility.Scope.FULL,
            packageVisibilityReviewAcknowledged = false,
        )

        assertEquals(StartupGateState.READY, gateState)
        assertTrue(shouldCreateDetectorViewModels(gateState))
    }

    @Test
    fun `restricted package visibility requires explicit acknowledgement`() {
        val gateState = resolveStartupGateState(
            consentDecisionsLoaded = true,
            notificationPrefs = ScanNotificationPrefs(
                notificationsPrompted = true,
                liveUpdatesPrompted = true,
            ),
            notificationPermissionState = ScanNotificationPermissionState(
                notificationsGranted = true,
                liveUpdatesSupported = true,
                liveUpdatesGranted = true,
            ),
            packageVisibilityLoaded = true,
            packageVisibility = PackageVisibility.Scope.RESTRICTED,
            packageVisibilityReviewAcknowledged = false,
        )

        assertEquals(StartupGateState.REQUIRES_POLICY_REVIEW, gateState)
        assertFalse(shouldCreateDetectorViewModels(gateState))
    }

    @Test
    fun `answered prefs unlock detector creation`() {
        val gateState = resolveStartupGateState(
            consentDecisionsLoaded = true,
            notificationPrefs = ScanNotificationPrefs(
                notificationsPrompted = true,
                liveUpdatesPrompted = true,
            ),
            notificationPermissionState = ScanNotificationPermissionState(
                notificationsGranted = true,
                liveUpdatesSupported = true,
                liveUpdatesGranted = true,
            ),
            packageVisibilityLoaded = true,
            packageVisibility = PackageVisibility.Scope.FULL,
            packageVisibilityReviewAcknowledged = true,
        )

        assertEquals(StartupGateState.READY, gateState)
        assertTrue(shouldCreateDetectorViewModels(gateState))
    }

}
