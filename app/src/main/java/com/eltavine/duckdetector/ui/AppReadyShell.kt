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

import io.github.xiaotong6666.uihelper.chrome.AdaptiveNavigationShell
import io.github.xiaotong6666.uihelper.glasmio.AdaptiveBackdropHost
import android.widget.Toast
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.text.BasicText
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.eltavine.duckdetector.BuildConfig
import com.eltavine.duckdetector.R
import com.eltavine.duckdetector.core.detector.ConsentDecision
import com.eltavine.duckdetector.core.detector.ConsentId
import android.os.SystemClock
import com.eltavine.duckdetector.core.evidence.ScanEpoch
import com.eltavine.duckdetector.core.native.NativeFailStop
import com.eltavine.duckdetector.integrity.CardIntegrityAudit
import com.eltavine.duckdetector.integrity.FailStopPreference
import com.eltavine.duckdetector.core.navigation.DuckNavHost
import com.eltavine.duckdetector.core.navigation.DuckRoute
import com.eltavine.duckdetector.core.navigation.rememberDuckRoutes
import com.eltavine.duckdetector.core.ui.copyPlainTextToClipboard
import com.eltavine.duckdetector.core.ui.openExternalUri
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardUiState
import com.eltavine.duckdetector.features.dashboard.presentation.model.buildDashboardFindings
import com.eltavine.duckdetector.features.dashboard.presentation.model.buildDashboardOverview
import com.eltavine.duckdetector.features.dashboard.presentation.model.dashboardCardOrder
import com.eltavine.duckdetector.features.dashboard.presentation.model.enforceVerdictConsistency
import com.eltavine.duckdetector.features.dashboard.ui.DashboardScreen
import com.eltavine.duckdetector.features.settings.presentation.model.SettingsUiState
import com.eltavine.duckdetector.features.settings.ui.ConsentToggle
import com.eltavine.duckdetector.features.settings.ui.SettingsScreen
import com.eltavine.duckdetector.features.settings.ui.licenses.OpenSourceLicensesScreen
import com.eltavine.duckdetector.features.update.data.GitHubAccelerationStore
import com.eltavine.duckdetector.features.update.domain.GitHubAcceleration
import com.eltavine.duckdetector.features.update.domain.AvailableNightlyUpdate
import com.eltavine.duckdetector.features.update.domain.UpdateInstallResult
import com.eltavine.duckdetector.features.update.presentation.UpdateDownloadState
import com.eltavine.duckdetector.features.update.presentation.shouldOfferGitHubAcceleration
import com.eltavine.duckdetector.features.update.ui.GitHubAccelerationDialog
import com.eltavine.duckdetector.features.update.ui.NightlyUpdateDialog
import com.eltavine.duckdetector.features.update.ui.UpdateDownloadFailureToast
import com.eltavine.duckdetector.features.update.ui.UpdateViewModel
import com.eltavine.duckdetector.notifications.ScanProgressNotificationSnapshot
import com.eltavine.duckdetector.notifications.ScanProgressNotifier
import com.eltavine.duckdetector.ui.scan.DetectorScanViewModel
import com.eltavine.duckdetector.ui.scan.history.ScanHistoryJournal
import com.eltavine.duckdetector.ui.shell.AppDestination
import kotlinx.coroutines.launch
import io.github.xiaotong6666.uihelper.dialog.AdaptiveSceneDialogHost
import io.github.xiaotong6666.uihelper.dialog.isMiuixGlassDetailsDialogActive
import io.github.xiaotong6666.uihelper.dialog.rememberAdaptiveSceneDecisionState
import io.github.xiaotong6666.uihelper.dialog.rememberRetainedDialogPayload
import io.github.xiaotong6666.uihelper.mode.UiMode
import com.eltavine.duckdetector.core.designsystem.theme.DuckMiuixStyle

@Composable
internal fun AppReadyShell(
    history: ScanHistoryJournal,
    destination: AppDestination,
    onSelectDestination: (AppDestination) -> Unit,
    onUiModeChange: (UiMode) -> Unit,
    miuixStyle: DuckMiuixStyle,
    onMiuixStyleChange: (DuckMiuixStyle) -> Unit,
    consentDecisions: Map<ConsentId, ConsentDecision>,
    notificationPermissionState: com.eltavine.duckdetector.notifications.ScanNotificationPermissionState,
    automaticUpdateChecksEnabled: Boolean,
    onAutomaticUpdateChecksChange: (Boolean) -> Unit,
    onFailStopChange: (Boolean) -> Unit,
    failStopDialog: @Composable () -> Unit,
    failStopDialogActive: Boolean,
) {
    val context = LocalContext.current
    val appContext = context.applicationContext
    val failStopPreference = remember(appContext) { FailStopPreference.getInstance(appContext) }
    val failStopEnabled by failStopPreference.enabled.collectAsStateWithLifecycle(
        initialValue = failStopPreference.currentEnabled,
    )
    val updateOpenFailedMessage = stringResource(R.string.update_open_failed)
    val updateInstallPermissionMessage = stringResource(R.string.update_install_permission_required)
    val updateApkUnavailableMessage = stringResource(R.string.update_apk_unavailable)
    val updateInstallFailedMessage = stringResource(R.string.update_install_failed)
    val fallbackCopiedOpenedMessage = stringResource(R.string.update_install_fallback_copied_opened)
    val fallbackCopiedOnlyMessage = stringResource(R.string.update_install_fallback_copied_only)
    val fallbackOpenedOnlyMessage = stringResource(R.string.update_install_fallback_opened_only)
    val fallbackCopiedConfirmation = stringResource(R.string.update_install_link_copied)
    val scope = rememberCoroutineScope()
    val notifier = remember(appContext) { ScanProgressNotifier(appContext) }
    val updateFactory = remember(context) { updateViewModelFactory(context) }
    val updateViewModel: UpdateViewModel = viewModel(factory = updateFactory)
    val accelerationStore = remember(appContext) { GitHubAccelerationStore.getInstance(appContext) }
    val gitHubAcceleration by accelerationStore.acceleration.collectAsStateWithLifecycle(initialValue = null)
    var accelerationOfferDismissed by rememberSaveable { mutableStateOf(false) }
    val appLocale = LocalConfiguration.current.locales[0]
    val offerGitHubAcceleration = automaticUpdateChecksEnabled && !accelerationOfferDismissed &&
        gitHubAcceleration?.let { shouldOfferGitHubAcceleration(it, appLocale) } == true
    // Every detector session starts scanning when it is created, so the catalog order is the order
    // in which detector scans begin.
    val initialScan = remember { ScanEpoch.begin(SystemClock.elapsedRealtimeNanos()) }
    val audit = remember { CardIntegrityAudit() }
    val detectorSessions = DetectorFeatures.all.map { feature ->
        key(feature.id) { feature.rememberSession(initialScan, audit) }
    }
    val deviceProfile = DetectorFeatures.deviceProfile.rememberSession()
    // The scan coordinator, the dashboard and the export list detectors by id.
    val detectors = remember(detectorSessions) { detectorSessions.sortedBy { it.id.value } }
    val updateUiState by updateViewModel.uiState.collectAsStateWithLifecycle()
    val miuixGlass = isMiuixGlassDetailsDialogActive()
    var nightlyHasGlassSlot by remember { mutableStateOf(false) }
    val showAcceleration = offerGitHubAcceleration && (!miuixGlass || !nightlyHasGlassSlot)
    val accelerationDialogState = rememberAdaptiveSceneDecisionState(showAcceleration)
    val accelerationHasGlassSlot = miuixGlass && (showAcceleration || accelerationDialogState.isPresented)
    val visibleUpdate = updateUiState.availableUpdate.takeIf {
        updateUiState.isDialogVisible && (!accelerationHasGlassSlot || nightlyHasGlassSlot)
    }
    val updateDialogPayload = rememberRetainedDialogPayload(visibleUpdate)
    SideEffect { nightlyHasGlassSlot = miuixGlass && updateDialogPayload.value != null }

    val automaticUpdateCheckReady = automaticUpdateChecksEnabled && gitHubAcceleration != null &&
        !offerGitHubAcceleration && !accelerationDialogState.isPresented
    LaunchedEffect(updateViewModel, automaticUpdateChecksEnabled, automaticUpdateCheckReady) {
        if (automaticUpdateCheckReady) {
            updateViewModel.checkAutomatically()
        } else if (!automaticUpdateChecksEnabled) {
            updateViewModel.cancelAutomaticCheck()
        }
    }
    UpdateDownloadFailureToast(updateUiState)
    val scanViewModel: DetectorScanViewModel = viewModel(
        factory = remember(detectors, history) {
            DetectorScanViewModel.factory(detectors.map { it.summary }, history)
        },
    )
    val scanHistory by scanViewModel.history.counts.collectAsStateWithLifecycle()
    val scanState by scanViewModel.coordinator.state.collectAsStateWithLifecycle()
    val detectorSummaries = scanState.detectors
    val isDashboardLoading = scanState.isLoading
    val dashboardScanDurationMillis = scanState.timeline.durationMillis
    val dashboardScanCompletedAtEpochMillis = scanState.timeline.completedAtEpochMillis

    val dashboardState = remember(
        detectorSummaries,
        dashboardScanDurationMillis,
        dashboardScanCompletedAtEpochMillis,
        isDashboardLoading,
        failStopEnabled,
    ) {
        DashboardUiState(
            overview = buildDashboardOverview(
                contributions = detectorSummaries,
                scanDurationMillis = dashboardScanDurationMillis,
                scanCompletedAtEpochMillis = dashboardScanCompletedAtEpochMillis,
            ),
            topFindings = buildDashboardFindings(detectorSummaries),
            cardOrder = dashboardCardOrder(detectorSummaries),
            isLoading = isDashboardLoading,
        ).also {
            if (failStopEnabled && failStopPreference.currentEnabled) {
                it.enforceVerdictConsistency(detectorSummaries, NativeFailStop::terminate)
            }
        }
    }
    val settingsState = remember(updateUiState.status, automaticUpdateChecksEnabled, gitHubAcceleration, failStopEnabled) {
        SettingsUiState(
            versionName = BuildConfig.VERSION_NAME,
            versionCode = BuildConfig.VERSION_CODE,
            buildTimeUtc = BuildConfig.BUILD_TIME_UTC,
            buildHash = BuildConfig.BUILD_HASH,
            updateStatus = updateUiState.status.toSettingsUpdateStatus(),
            automaticUpdateChecksEnabled = automaticUpdateChecksEnabled,
            gitHubAccelerationEnabled = gitHubAcceleration == GitHubAcceleration.ENABLED,
            failStopEnabled = failStopEnabled,
        )
    }
    val onDecideDetectorConsent = rememberConsentDecisionHandler { id ->
        detectorSessions.first { it.id == id }.rescan()
    }
    val openPermissionSettings = rememberAppPermissionSettings {
        val permissionDetectorIds = DetectorFeatures.consentCards.filter { it.card.runtimePermissions.isNotEmpty() }
            .map { it.detectorId }.toSet()
        detectorSessions.filter { it.id in permissionDetectorIds }.forEach { it.rescan() }
    }
    val consentToggles = DetectorFeatures.consentCards.map { consentCard ->
        ConsentToggle(
            setting = consentCard.card.setting,
            onManagePermissions = if (consentCard.card.runtimePermissions.isEmpty()) null else openPermissionSettings,
            checked = consentDecisions.getValue(consentCard.consent.id) == ConsentDecision.GRANTED,
            onCheckedChange = { enabled ->
                onDecideDetectorConsent(consentCard, enabled)
            },
        )
    }
    val notificationSnapshot = remember(
        detectorSummaries.size,
        detectorSummaries.count { it.ready },
        dashboardState.overview,
        isDashboardLoading,
    ) {
        ScanProgressNotificationSnapshot(
            totalDetectorCount = detectorSummaries.size,
            readyDetectorCount = detectorSummaries.count { it.ready },
            dashboardOverview = dashboardState.overview,
            scanning = isDashboardLoading,
        )
    }

    LaunchedEffect(notificationPermissionState, notificationSnapshot) {
        notifier.update(
            permissionState = notificationPermissionState,
            snapshot = notificationSnapshot,
        )
    }

    // Keep tab handling inside Main so it cannot intercept back on the Licenses route.
    val navigator = rememberDuckRoutes()
    val openLicenses: () -> Unit = {
        navigator.pushUnique(DuckRoute.Licenses)
    }
    val backFromLicenses: () -> Unit = {
        navigator.pop()
    }

    val scene: @Composable () -> Unit = {
        DuckNavHost(
            backStack = navigator.backStack,
            onBack = backFromLicenses,
            main = {
                AdaptiveNavigationShell(
                    items = appNavigationItems(scanHistory),
                    selectedIndex = if (destination == AppDestination.MAIN) 0 else 1,
                    onSelectedIndexChange = { index ->
                        onSelectDestination(if (index == 0) AppDestination.MAIN else AppDestination.SETTINGS)
                    },
                ) { page, padding, _, pageModifier ->
                    when (page) {
                        0 -> DashboardScreen(
                            uiState = dashboardState,
                            history = scanHistory,
                            detectors = detectors,
                            deviceProfile = deviceProfile,
                            scaffoldPadding = padding,
                            pageModifier = pageModifier,
                        )
                        else -> SettingsScreen(
                            uiState = settingsState,
                            consentToggles = consentToggles,
                            onUiModeChange = onUiModeChange,
                            miuixStyle = miuixStyle,
                            onMiuixStyleChange = onMiuixStyleChange,
                            onCheckForUpdates = updateViewModel::onSettingsUpdateAction,
                            onAutomaticUpdateChecksChange = onAutomaticUpdateChecksChange,
                            onGitHubAccelerationChange = { enabled ->
                                scope.launch { accelerationStore.setEnabled(enabled) }
                            },
                            onFailStopChange = onFailStopChange,
                            onOpenLicenses = openLicenses,
                            scaffoldPadding = padding,
                            pageModifier = pageModifier,
                            modifier = Modifier.fillMaxSize(),
                        )
                    }
                }
            },
            licenses = {
                OpenSourceLicensesScreen(onBack = backFromLicenses, modifier = Modifier.fillMaxSize())
            },
        )
    }
    val dialogs: @Composable () -> Unit = {
        updateDialogPayload.value?.let { availableUpdate ->
            NightlyUpdateDialog(
                show = visibleUpdate != null,
                currentVersionName = BuildConfig.VERSION_NAME,
                update = availableUpdate,
                downloadState = updateUiState.download,
                onDismiss = updateViewModel::dismissUpdate,
                onDismissFinished = updateDialogPayload.onDismissFinished,
                onViewChanges = {
                    if (!openExternalUri(context, availableUpdate.compareUrl)) {
                        Toast.makeText(
                            context,
                            updateOpenFailedMessage,
                            Toast.LENGTH_SHORT,
                        ).show()
                    }
                },
                onConfirm = {
                    when (updateUiState.download) {
                        is UpdateDownloadState.Ready -> {
                            when (val installResult = updateViewModel.installDownloaded()) {
                                UpdateInstallResult.PermissionRequired -> Toast.makeText(
                                    context,
                                    updateInstallPermissionMessage,
                                    Toast.LENGTH_LONG,
                                ).show()

                                UpdateInstallResult.ApkUnavailable,
                                UpdateInstallResult.Failed -> {
                                    val fallback = fallbackFromFailedLocalInstall(
                                        result = installResult,
                                        downloadUrl = updateUiState.availableUpdate?.downloadUrl,
                                        copy = { url ->
                                            copyPlainTextToClipboard(
                                                context,
                                                "Duck Detector APK",
                                                url,
                                                fallbackCopiedConfirmation,
                                            )
                                        },
                                        open = { url -> openExternalUri(context, url) },
                                    )
                                    val message = when {
                                        fallback?.let { it.copied && it.browserOpened } == true -> fallbackCopiedOpenedMessage
                                        fallback?.copied == true -> fallbackCopiedOnlyMessage
                                        fallback?.browserOpened == true -> fallbackOpenedOnlyMessage
                                        installResult == UpdateInstallResult.ApkUnavailable -> updateApkUnavailableMessage
                                        else -> updateInstallFailedMessage
                                    }
                                    Toast.makeText(context, message, Toast.LENGTH_LONG).show()
                                }

                                UpdateInstallResult.Launched -> Unit
                            }
                        }

                        else -> updateViewModel.downloadUpdate()
                    }
                },
            )
        }
        GitHubAccelerationDialog(
            show = showAcceleration,
            state = accelerationDialogState,
            onEnable = { scope.launch { accelerationStore.setEnabled(true) } },
            onDecline = { scope.launch { accelerationStore.setEnabled(false) } },
            onDismiss = { accelerationOfferDismissed = true },
        )
        failStopDialog()
    }

    AdaptiveBackdropHost(
        reuseNavigationBackdrop = true,
        navigationSourceActive = navigator.current() == DuckRoute.Main,
    ) {
        AdaptiveSceneDialogHost(
            active = failStopDialogActive || accelerationHasGlassSlot || updateDialogPayload.value != null,
            content = scene,
            dialogs = dialogs,
        )
    }
}
