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

package com.eltavine.duckdetector.features.dashboard.ui

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.layout.consumeWindowInsets
import io.github.xiaotong6666.uihelper.chrome.hasAdaptiveGlasmioLargeTitle
import io.github.xiaotong6666.uihelper.chrome.AdaptiveGlasmioLargeTitle
import io.github.xiaotong6666.uihelper.chrome.BindAdaptivePageScroll
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.add
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberOverscrollEffect
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ProgressIndicatorDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.eltavine.duckdetector.core.designsystem.components.StatusBarProtection
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.designsystem.components.DuckPanel
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.ui.components.LocalDetectorCardExpansionSignal
import com.eltavine.duckdetector.core.ui.components.LocalDetectorCardLoading
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.detector.DetectorSession
import com.eltavine.duckdetector.core.ui.detector.DeviceProfileSession
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardCopyMapper
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardFindingModel
import com.eltavine.duckdetector.features.dashboard.ui.copy.DashboardOwnedCopy
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardUiState
import com.eltavine.duckdetector.features.dashboard.presentation.model.ScanHistoryCounts
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveCircularProgressIndicator
import io.github.xiaotong6666.uihelper.glasmio.GlasmioActivityIndicator
import io.github.xiaotong6666.uihelper.mode.UiMode
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.adaptive.adaptiveContainerContentColor
import io.github.xiaotong6666.uihelper.adaptive.adaptivePrimaryColor
import io.github.xiaotong6666.uihelper.adaptive.adaptiveScrollableOverscrollEffect
import io.github.xiaotong6666.uihelper.adaptive.adaptiveSecondaryTextColor
import io.github.xiaotong6666.uihelper.adaptive.adaptiveValue
import io.github.xiaotong6666.uihelper.adaptive.adaptiveVerticalScrollFeedback
import io.github.xiaotong6666.uihelper.adaptive.adaptiveViewportOverscroll
import io.github.xiaotong6666.uihelper.adaptive.UiContentSpacing
import kotlinx.coroutines.launch

@Composable
fun DashboardScreen(
    uiState: DashboardUiState,
    history: ScanHistoryCounts = ScanHistoryCounts(),
    detectors: List<DetectorSession>,
    deviceProfile: DeviceProfileSession,
    modifier: Modifier = Modifier,
    scaffoldPadding: PaddingValues? = null,
    pageModifier: Modifier = Modifier,
) {
    val pageOverscrollEffect = rememberOverscrollEffect()
    val listState = rememberLazyListState()
    BindAdaptivePageScroll(listState)
    val nativeGlassTitle = hasAdaptiveGlasmioLargeTitle()
    val coroutineScope = rememberCoroutineScope()
    // Cards save the last consumed signal. Keep the counter, but don't replay an old request.
    val lastExpansionSignal = rememberSaveable { mutableLongStateOf(0L) }
    var expansionRequest by remember { mutableStateOf<DashboardExpansionRequest?>(null) }
    val spacing = UiContentSpacing.current
    val hostedHorizontalInset = adaptiveValue(
        material = spacing.materialHorizontal,
        miuix = spacing.miuixHorizontal,
        glasmio = 0.dp,
        fluent = spacing.materialHorizontal,
    )
    val pageSpacing = adaptiveValue(
        material = spacing.dashboardItemGapMaterial,
        miuix = spacing.dashboardItemGapMiuix,
        glasmio = spacing.dashboardItemGapGlasmio,
        fluent = 6.dp,
    )
    val isFluent = LocalUiMode.current == UiMode.Fluent
    val showStandaloneMaterialChrome = adaptiveValue(
        material = scaffoldPadding == null,
        miuix = false,
        glasmio = scaffoldPadding == null,
    )
    val layoutDirection = LocalLayoutDirection.current
    val orderedDetectors = remember(uiState.cardOrder, detectors) {
        val detectorsById = detectors.associateBy { it.id }
        uiState.cardOrder.mapNotNull { detectorsById[it] }
    }
    val exportReport = rememberReportExporter(uiState, orderedDetectors, deviceProfile)

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(DuckTheme.palette.groupedBackground)
            // Render at the entire page viewport, not at an inset card or scroll item.
            // The LazyColumn below supplies the scroll deltas to the same native effect.
            .then(if (nativeGlassTitle) Modifier else Modifier.adaptiveViewportOverscroll(pageOverscrollEffect)),
    ) {
        LazyColumn(
            state = listState,
            modifier = Modifier
                .fillMaxSize()
                // uihelper preserves the native MIUIX ordering: elastic overscroll remains outside
                // the top-bar nested-scroll observer so its rebound cannot collapse chrome.
                .then(if (nativeGlassTitle && scaffoldPadding != null) Modifier.consumeWindowInsets(scaffoldPadding) else Modifier.adaptiveVerticalScrollFeedback())
                .then(pageModifier),
            // Inside GlasmioPageBody, the factory tracks child scroll/fling dispatch so
            // its page-level fallback does not consume the same edge gesture.
            overscrollEffect = adaptiveScrollableOverscrollEffect(pageOverscrollEffect),
            verticalArrangement = Arrangement.spacedBy(pageSpacing),
            contentPadding = if (scaffoldPadding != null) {
                // MIUIX owns the top bar and navigation bar. Their insets must not be re-applied.
                PaddingValues(
                    start = scaffoldPadding.calculateStartPadding(layoutDirection) + hostedHorizontalInset,
                    top = scaffoldPadding.calculateTopPadding() + if (nativeGlassTitle) 0.dp else spacing.pageTop,
                    end = scaffoldPadding.calculateEndPadding(layoutDirection) + hostedHorizontalInset,
                    bottom = scaffoldPadding.calculateBottomPadding() + when {
                        nativeGlassTitle -> 0.dp
                        isFluent -> spacing.dashboardBottom + 16.dp
                        else -> spacing.dashboardBottom
                    },
                )
            } else {
                WindowInsets.safeDrawing
                    .add(WindowInsets(left = spacing.materialHorizontal, top = spacing.pageTop, right = spacing.materialHorizontal, bottom = spacing.dashboardStandaloneBottom))
                    .asPaddingValues()
            },
        ) {
            // Hosted pages put brand actions in the real app bar. Keep the original
            // inline brand header only for standalone/dashboard preview hosts.
            if (nativeGlassTitle) {
                item(key = "glass-large-title") { AdaptiveGlasmioLargeTitle() }
            } else if (showStandaloneMaterialChrome) {
                item { BrandHeader(history = history) }
            }
            item {
                DashboardSummarySection(
                    uiState = uiState,
                    onExportReport = exportReport,
                    onFindingClick = { finding ->
                        val detectorId = finding.detectorId ?: return@DashboardSummarySection
                        val detectorIndex = orderedDetectors.indexOfFirst { it.id == detectorId }
                        if (detectorIndex >= 0) {
                            val detectorStartIndex = (if (showStandaloneMaterialChrome || nativeGlassTitle) 2 else 1) +
                                (if (isFluent && orderedDetectors.isNotEmpty()) 1 else 0)
                            coroutineScope.launch {
                                listState.animateScrollToItem(detectorStartIndex + detectorIndex)
                                lastExpansionSignal.longValue += 1L
                                expansionRequest = DashboardExpansionRequest(detectorId, lastExpansionSignal.longValue)
                            }
                        }
                    },
                )
            }
            if (isFluent && orderedDetectors.isNotEmpty()) {
                item(key = "fluent-detectors-header") {
                    DashboardOwnedCopy {
                        val header = DashboardCopyMapper.detectorSectionCopy(orderedDetectors.size)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 2.dp, end = 2.dp, top = 12.dp, bottom = 4.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            WrapSafeText(
                                text = header.title.resolve(),
                                style = MaterialTheme.typography.titleSmall.copy(
                                    fontSize = 14.sp,
                                    fontWeight = FontWeight.SemiBold,
                                ),
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            WrapSafeText(
                                text = header.count.resolve(),
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 12.sp),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
            items(
                items = orderedDetectors,
                key = { detector -> detector.id.value },
            ) { detector ->
                val expansionSignal = expansionRequest?.takeIf { it.detectorId == detector.id }?.signal ?: 0L
                CompositionLocalProvider(
                    LocalDetectorCardExpansionSignal provides expansionSignal,
                    LocalDetectorCardLoading provides (detector.id in uiState.overview.pendingDetectorIds),
                ) {
                    detector.Card()
                }
            }
            item {
                deviceProfile.Card()
            }
        }

        if (showStandaloneMaterialChrome) {
            StatusBarProtection(modifier = Modifier.align(Alignment.TopCenter))
        }
    }
}

private data class DashboardExpansionRequest(
    val detectorId: DetectorId,
    val signal: Long,
)

@Composable
private fun DashboardSummarySection(
    uiState: DashboardUiState,
    onExportReport: () -> Unit,
    onFindingClick: (DashboardFindingModel) -> Unit,
) {
    if (uiState.isLoading) {
        DashboardLoadingOverlay(completed = uiState.completedCount, total = uiState.cardOrder.size)
    } else {
        Column(verticalArrangement = Arrangement.spacedBy(if (LocalUiMode.current == UiMode.Fluent) 8.dp else 12.dp)) {
            DashboardOverviewCard(model = uiState.overview, onExportReport = onExportReport)
            DashboardFindingsCard(findings = uiState.topFindings, onFindingClick = onFindingClick)
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun DashboardLoadingOverlay(completed: Int, total: Int) {
    DashboardOwnedCopy {
        val copy = DashboardCopyMapper.loadingCopy(completed, total)
        DuckPanel {
            Column(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 28.dp, vertical = 44.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                when (LocalUiMode.current) {
                    UiMode.Material -> LoadingIndicator(modifier = Modifier.size(56.dp))
                    UiMode.Glasmio -> GlasmioActivityIndicator()
                    UiMode.Miuix, UiMode.Fluent -> AdaptiveCircularProgressIndicator(size = 48.dp)
                }
                WrapSafeText(
                    text = copy.title.resolve(),
                    modifier = Modifier.padding(top = 6.dp),
                    style = DuckTypography.LoadingTitle,
                    color = adaptiveContainerContentColor(),
                    textAlign = TextAlign.Center,
                )
                WrapSafeText(
                    text = copy.summary.resolve(),
                    style = DuckTypography.LoadingSupporting,
                    color = adaptiveSecondaryTextColor(),
                    textAlign = TextAlign.Center,
                )
            }
            val fraction by animateFloatAsState(
                targetValue = completed.toFloat() / total,
                animationSpec = ProgressIndicatorDefaults.ProgressAnimationSpec,
            )
            val color = adaptivePrimaryColor()
            LinearProgressIndicator(
                progress = { fraction },
                modifier = Modifier.fillMaxWidth(),
                color = color,
                trackColor = color.copy(alpha = 0.12f),
                drawStopIndicator = {},
            )
        }
    }
}
