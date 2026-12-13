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
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.text.BasicText
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.outlined.Home as HomeOutline
import androidx.compose.material.icons.outlined.Settings as SettingsOutline
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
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
import com.eltavine.duckdetector.core.navigation.DuckNavHost
import com.eltavine.duckdetector.core.navigation.DuckRoute
import com.eltavine.duckdetector.core.navigation.rememberDuckRoutes
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.ui.copyPlainTextToClipboard
import com.eltavine.duckdetector.core.ui.openExternalUri
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardUiState
import com.eltavine.duckdetector.features.dashboard.presentation.model.buildDashboardFindings
import com.eltavine.duckdetector.features.dashboard.presentation.model.buildDashboardOverview
import com.eltavine.duckdetector.features.dashboard.presentation.model.dashboardCardOrder
import com.eltavine.duckdetector.features.dashboard.ui.DashboardScreen
import com.eltavine.duckdetector.features.dashboard.ui.DashboardTelegramAction
import com.eltavine.duckdetector.features.dashboard.ui.DashboardTopBarBrandIcon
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
import com.eltavine.duckdetector.features.update.ui.UpdateViewModel
import com.eltavine.duckdetector.notifications.ScanProgressNotificationSnapshot
import com.eltavine.duckdetector.notifications.ScanProgressNotifier
import com.eltavine.duckdetector.ui.scan.DetectorScanViewModel
import com.eltavine.duckdetector.ui.scan.history.ScanHistoryJournal
import com.eltavine.duckdetector.ui.shell.AppDestination
import com.eltavine.duckdetector.core.designsystem.components.DuckNavigationShell
import com.eltavine.duckdetector.core.designsystem.theme.LocalDuckStyle
import androidx.activity.compose.BackHandler
import io.github.xiaotong6666.uihelper.chrome.NavigationShellItem
import io.github.xiaotong6666.uihelper.chrome.NavigationShellPagerGesturePolicy
import io.github.xiaotong6666.uihelper.adaptive.WrapSafeText
import io.github.xiaotong6666.uihelper.adaptive.adaptiveValue
import kotlinx.coroutines.launch
import io.github.xiaotong6666.uihelper.dialog.rememberRetainedDialogPayload
import com.eltavine.duckdetector.core.designsystem.theme.DuckStyle

@Composable
internal fun AppReadyShell(
    history: ScanHistoryJournal,
    destination: AppDestination,
    onSelectDestination: (AppDestination) -> Unit,
    onUiModeChange: (DuckStyle) -> Unit,
    consentDecisions: Map<ConsentId, ConsentDecision>,
    notificationPermissionState: com.eltavine.duckdetector.notifications.ScanNotificationPermissionState,
) {
    val context = LocalContext.current
    val appContext = context.applicationContext
    val updateOpenFailedMessage = stringResource(R.string.update_open_failed)
    val updateDownloadFailedMessage = stringResource(R.string.update_download_failed)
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
    val offerGitHubAcceleration = !accelerationOfferDismissed &&
        gitHubAcceleration?.let { shouldOfferGitHubAcceleration(it, appLocale) } == true
    // Every detector session starts scanning when it is created, so the catalog order is the order
    // in which detector scans begin.
    val initialScan = remember { ScanEpoch.begin(SystemClock.elapsedRealtimeNanos()) }
    val detectorSessions = DetectorFeatures.all.map { feature ->
        key(feature.id) { feature.rememberSession(initialScan) }
    }
    val deviceProfile = DetectorFeatures.deviceProfile.rememberSession()
    // The scan coordinator, the dashboard and the export list detectors by id.
    val detectors = remember(detectorSessions) { detectorSessions.sortedBy { it.id.value } }
    val updateUiState by updateViewModel.uiState.collectAsStateWithLifecycle()
    val visibleUpdate = updateUiState.availableUpdate.takeIf { updateUiState.isDialogVisible }
    val updateDialogPayload = rememberRetainedDialogPayload(visibleUpdate)

    val automaticUpdateCheckReady = gitHubAcceleration != null && !offerGitHubAcceleration
    LaunchedEffect(updateViewModel, automaticUpdateCheckReady) {
        if (automaticUpdateCheckReady) {
            updateViewModel.checkAutomatically()
        }
    }
    LaunchedEffect(updateUiState.download) {
        if (updateUiState.download is UpdateDownloadState.Failed) {
            Toast.makeText(context, updateDownloadFailedMessage, Toast.LENGTH_SHORT).show()
        }
    }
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
        )
    }
    val settingsState = remember(updateUiState.status, gitHubAcceleration) {
        SettingsUiState(
            versionName = BuildConfig.VERSION_NAME,
            versionCode = BuildConfig.VERSION_CODE,
            buildTimeUtc = BuildConfig.BUILD_TIME_UTC,
            buildHash = BuildConfig.BUILD_HASH,
            updateStatus = updateUiState.status.toSettingsUpdateStatus(),
            gitHubAccelerationEnabled = gitHubAcceleration == GitHubAcceleration.ENABLED,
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

    Box(modifier = Modifier.fillMaxSize()) {
        DuckNavHost(
            backStack = navigator.backStack,
            onBack = backFromLicenses,
            main = {
                BackHandler(LocalDuckStyle.current == DuckStyle.Glasmio && destination == AppDestination.SETTINGS) {
                    onSelectDestination(AppDestination.MAIN)
                }
                DuckNavigationShell(
                    items = listOf(
                        NavigationShellItem(
                            title = stringResource(R.string.navigation_home),
                            topBarTitle = "Duck Detector",
                            compactTopBarTitle = "Duck Detector",
                            icon = Icons.Outlined.HomeOutline,
                            selectedIcon = Icons.Rounded.Home,
                            leadingContent = { DashboardTopBarBrandIcon(scanHistory) },
                            largeTitleLeadingContent = { DashboardTopBarBrandIcon(scanHistory) },
                            materialTitleContent = {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    DashboardTopBarBrandIcon(scanHistory)
                                    Spacer(modifier = Modifier.size(10.dp))
                                    Text("Duck Detector", maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                            },
                            trailingContent = { DashboardTelegramAction() },
                        ),
                        NavigationShellItem(
                            title = stringResource(R.string.navigation_settings),
                            topBarTitle = stringResource(com.eltavine.duckdetector.features.settings.ui.R.string.settings_title),
                            icon = Icons.Outlined.SettingsOutline,
                            selectedIcon = Icons.Rounded.Settings,
                            pagerGesturePolicy = NavigationShellPagerGesturePolicy.RegionAware,
                        ),
                    ),
                    selectedIndex = if (destination == AppDestination.MAIN) 0 else 1,
                    onSelectedIndexChange = { index ->
                        onSelectDestination(if (index == 0) AppDestination.MAIN else AppDestination.SETTINGS)
                    },
                ) { page, padding, pageModifier ->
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
                            onCheckForUpdates = updateViewModel::onSettingsUpdateAction,
                            onGitHubAccelerationChange = { enabled ->
                                scope.launch { accelerationStore.setEnabled(enabled) }
                            },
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

        if (offerGitHubAcceleration) {
            GitHubAccelerationDialog(
                onEnable = { scope.launch { accelerationStore.setEnabled(true) } },
                onDecline = { scope.launch { accelerationStore.setEnabled(false) } },
                onDismiss = { accelerationOfferDismissed = true },
            )
        }
    }
}
