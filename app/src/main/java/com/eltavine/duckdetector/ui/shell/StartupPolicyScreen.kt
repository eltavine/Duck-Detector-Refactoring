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

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.add
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.LargeFlexibleTopAppBar
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.R
import com.eltavine.duckdetector.core.detector.ConsentDecision
import com.eltavine.duckdetector.core.detector.ConsentId
import com.eltavine.duckdetector.features.dashboard.presentation.model.ScanHistoryCounts
import com.eltavine.duckdetector.features.dashboard.ui.DashboardTopBarBrandIcon
import com.eltavine.duckdetector.notifications.ScanNotificationPermissionState
import com.eltavine.duckdetector.notifications.preferences.ScanNotificationPrefs
import com.eltavine.duckdetector.sdk.PackageVisibility
import com.eltavine.duckdetector.ui.rememberAppPermissionSettings
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveContent
import io.github.xiaotong6666.uihelper.adaptive.adaptiveVerticalScrollFeedback
import io.github.xiaotong6666.uihelper.chrome.FluentPageScaffold
import io.github.xiaotong6666.uihelper.chrome.GlasmioCollapsingLazyPage
import io.github.xiaotong6666.uihelper.chrome.MiuixGlassBackdropHost
import io.github.xiaotong6666.uihelper.common.boundedItem
import io.github.xiaotong6666.uihelper.material.scaffold.ExpressiveScaffold
import io.github.xiaotong6666.uihelper.material.scaffold.expressiveTopAppBarColors
import io.github.xiaotong6666.uihelper.material.scaffold.materialTopBarEdgeToEdgeInsets
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold as MiuixScaffold
import top.yukonga.miuix.kmp.theme.MiuixTheme

@OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class)
@Composable
internal fun StartupPolicyScreen(
    history: ScanHistoryCounts,
    gateState: StartupGateState,
    notificationPrefs: ScanNotificationPrefs?,
    notificationPermissionState: ScanNotificationPermissionState,
    consentCards: List<DetectorConsentCard>,
    consentDecisions: Map<ConsentId, ConsentDecision>?,
    packageVisibilityState: PackageVisibility?,
    packageVisibilityReviewAcknowledged: Boolean,
    onAllowNotifications: () -> Unit,
    onSkipNotifications: () -> Unit,
    onOpenLiveUpdateSettings: () -> Unit,
    onUseRegularNotifications: () -> Unit,
    onDecideConsent: (DetectorConsentCard, granted: Boolean) -> Unit,
    onAcknowledgePackageVisibility: () -> Unit,
    showUiStyleSelection: Boolean,
    onUiModeChange: (UiMode) -> Unit,
    modifier: Modifier = Modifier,
) {
    val openPermissionSettings = rememberAppPermissionSettings()
    val uiMode = LocalUiMode.current
    val cards = if (
        gateState == StartupGateState.LOADING ||
        notificationPrefs == null ||
        consentDecisions == null ||
        packageVisibilityState == null
    ) {
        emptyList()
    } else {
        listOf(
            notificationPolicyCard(
                notificationPrefs = notificationPrefs,
                permissionState = notificationPermissionState,
                onAllowNotifications = onAllowNotifications,
                onSkipNotifications = onSkipNotifications,
            ),
            liveUpdatePolicyCard(
                notificationPrefs = notificationPrefs,
                permissionState = notificationPermissionState,
                onOpenLiveUpdateSettings = onOpenLiveUpdateSettings,
                onUseRegularNotifications = onUseRegularNotifications,
            ),
        ) + consentCards.map { consentCard ->
            consentPolicyCard(
                prompt = consentCard.card.prompt,
                onManagePermissions = if (consentCard.card.runtimePermissions.isEmpty()) null else openPermissionSettings,
                decision = consentDecisions.getValue(consentCard.consent.id),
                onDecide = { granted -> onDecideConsent(consentCard, granted) },
            )
        } + listOf(
            packageManagerPolicyCard(
                packageVisibilityState = packageVisibilityState,
                packageVisibilityReviewAcknowledged = packageVisibilityReviewAcknowledged,
                onAcknowledgePackageVisibility = onAcknowledgePackageVisibility,
            ),
        )
    }
    val resolvedCount = cards.count { !it.requiresAction }
    val totalCount = cards.size.coerceAtLeast(1)
    val progress = resolvedCount.toFloat() / totalCount.toFloat()

    AdaptiveContent(
        miuix = {
            val scrollState = rememberScrollState()
            val scrollBehavior = MiuixScrollBehavior()
            MiuixGlassBackdropHost { viewportBackdrop ->
                MiuixScaffold(
                    modifier = modifier.fillMaxSize(),
                    containerColor = MiuixTheme.colorScheme.surface,
                    contentWindowInsets = WindowInsets.systemBars
                        .add(WindowInsets.displayCutout)
                        .only(WindowInsetsSides.Horizontal),
                    topBar = {
                        StartupMiuixTopBar(
                            title = stringResource(R.string.startup_review_label),
                            scrollBehavior = scrollBehavior,
                            history = history,
                        )
                    },
                ) { innerPadding ->
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .then(viewportBackdrop)
                            .nestedScroll(scrollBehavior.nestedScrollConnection)
                            .adaptiveVerticalScrollFeedback()
                            .verticalScroll(scrollState, overscrollEffect = null),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Column(
                            modifier = Modifier
                                .widthIn(max = 560.dp)
                                .fillMaxWidth()
                                .padding(innerPadding)
                                .padding(horizontal = 12.dp, vertical = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            StartupPolicyHero(
                                gateState = gateState,
                                resolvedCount = resolvedCount,
                                totalCount = totalCount,
                                progress = progress,
                            )
                            if (showUiStyleSelection) {
                                StartupUiStyleCard(
                                    uiMode = uiMode,
                                    onUiModeChange = onUiModeChange,
                                )
                            }
                            if (gateState == StartupGateState.LOADING) {
                                LoadingPolicyCard()
                            } else {
                                cards.forEach { card -> StartupPolicyCard(card = card) }
                            }
                        }
                    }
                }
            }
        },
        material = {
            val scrollState = rememberScrollState()
            val scrollBehavior = TopAppBarDefaults.exitUntilCollapsedScrollBehavior()
            ExpressiveScaffold(
                modifier = modifier
                    .fillMaxSize()
                    .nestedScroll(scrollBehavior.nestedScrollConnection),
                topBar = {
                    LargeFlexibleTopAppBar(
                        title = {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                DashboardTopBarBrandIcon(history)
                                Spacer(modifier = Modifier.size(10.dp))
                                Text(text = stringResource(R.string.startup_review_label))
                            }
                        },
                        colors = expressiveTopAppBarColors(),
                        scrollBehavior = scrollBehavior,
                        windowInsets = materialTopBarEdgeToEdgeInsets(),
                    )
                },
            ) { innerPadding ->
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(scrollState),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Column(
                        modifier = Modifier
                            .widthIn(max = 560.dp)
                            .fillMaxWidth()
                            .padding(innerPadding)
                            .padding(horizontal = 16.dp, vertical = 16.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        StartupPolicyHero(
                            gateState = gateState,
                            resolvedCount = resolvedCount,
                            totalCount = totalCount,
                            progress = progress,
                        )
                        if (showUiStyleSelection) {
                            StartupUiStyleCard(
                                uiMode = uiMode,
                                onUiModeChange = onUiModeChange,
                            )
                        }
                        if (gateState == StartupGateState.LOADING) {
                            LoadingPolicyCard()
                        } else {
                            cards.forEach { card -> StartupPolicyCard(card = card) }
                        }
                    }
                }
            }
        },
        glasmio = {
            GlasmioCollapsingLazyPage(
                title = stringResource(R.string.startup_review_label),
                modifier = modifier.fillMaxSize(),
                leadingContent = { DashboardTopBarBrandIcon(history) },
            ) {
                boundedItem(key = "startup-hero", maxWidth = 560.dp) {
                    StartupPolicyHero(
                        gateState = gateState,
                        resolvedCount = resolvedCount,
                        totalCount = totalCount,
                        progress = progress,
                    )
                }
                if (showUiStyleSelection) {
                    boundedItem(key = "startup-ui-style", maxWidth = 560.dp) {
                        StartupUiStyleCard(
                            uiMode = uiMode,
                            onUiModeChange = onUiModeChange,
                        )
                    }
                }
                if (gateState == StartupGateState.LOADING) {
                    boundedItem(key = "startup-loading", maxWidth = 560.dp) { LoadingPolicyCard() }
                } else {
                    cards.forEachIndexed { index, card ->
                        boundedItem(key = "startup-policy-$index", maxWidth = 560.dp) { StartupPolicyCard(card = card) }
                    }
                }
            }
        },
        fluent = {
            val scrollState = rememberScrollState()
            FluentPageScaffold(
                title = stringResource(R.string.startup_review_label),
                modifier = modifier.fillMaxSize(),
                leadingContent = { DashboardTopBarBrandIcon(history) },
            ) { innerPadding ->
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(scrollState),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Column(
                        modifier = Modifier
                            .widthIn(max = 560.dp)
                            .fillMaxWidth()
                            .padding(innerPadding)
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        StartupPolicyHero(
                            gateState = gateState,
                            resolvedCount = resolvedCount,
                            totalCount = totalCount,
                            progress = progress,
                        )
                        if (showUiStyleSelection) {
                            StartupUiStyleCard(
                                uiMode = uiMode,
                                onUiModeChange = onUiModeChange,
                            )
                        }
                        if (gateState == StartupGateState.LOADING) {
                            LoadingPolicyCard()
                        } else {
                            cards.forEach { card -> StartupPolicyCard(card = card) }
                        }
                    }
                }
            }
        },
    )
}
