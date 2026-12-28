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

package com.eltavine.duckdetector.features.tee.ui.card

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Details
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material.icons.rounded.VerifiedUser
import com.eltavine.duckdetector.core.ui.components.DuckIcon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveCardActionGroup
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.layout.IntrinsicSize
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.designsystem.theme.AdaptiveShapeTokens
import com.eltavine.duckdetector.core.designsystem.theme.ShapeTokens
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.ui.components.DetectorActionButton
import com.eltavine.duckdetector.core.ui.components.DetectorCardFrame
import com.eltavine.duckdetector.core.ui.components.DetectorSectionGroup
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.presentation.rememberStatusAppearance
import com.eltavine.duckdetector.features.tee.presentation.model.TeeCardModel
import com.eltavine.duckdetector.features.tee.presentation.model.TeeFooterActionId
import com.eltavine.duckdetector.features.tee.presentation.model.TeeFooterActionModel
import com.eltavine.duckdetector.features.tee.presentation.model.TeeHeaderFact
import com.eltavine.duckdetector.features.tee.ui.TeeCertificatesDialog
import com.eltavine.duckdetector.features.tee.ui.TeeDetailsDialog
import io.github.xiaotong6666.uihelper.adaptive.adaptiveValue
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun TeeDetectorCard(
    model: TeeCardModel,
    showDetailsDialog: Boolean,
    showCertificatesDialog: Boolean,
    onExpandedChange: (Boolean) -> Unit,
    onFooterAction: (TeeFooterActionId) -> Unit,
    onDismissDetails: () -> Unit,
    onDismissCertificates: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val cardCopy = model.visibleCopy()
    CompositionLocalProvider(LocalDetectorCopyScope provides DetectorCopyScope.Resolved) {
        // Keep the dialog composables mounted while show changes to false. Native MIUIX
        // overlays need the same instance to finish their transition before releasing the host.
        TeeDetailsDialog(
            show = showDetailsDialog,
            exportText = model.exportText,
            certificateCount = model.certificateSummary.certificates.size,
            onDismiss = onDismissDetails,
        )

        TeeCertificatesDialog(
            show = showCertificatesDialog,
            label = model.certificateSummary.visibleLabel().resolve(),
            count = model.certificateSummary.visibleCount().resolve(),
            certificates = model.certificateSummary.certificates,
            onDismiss = onDismissCertificates,
        )

        val isFluent = LocalUiMode.current == UiMode.Fluent
        val fluentStatusRows = model.highlightSignals.takeIf { isFluent }.orEmpty()
        DetectorCardFrame(
            title = cardCopy.title.resolve(),
            subtitle = cardCopy.subtitle.resolve(),
            status = model.status,
            verdict = cardCopy.verdict.resolve(),
            summary = cardCopy.summary.resolve(),
            leadingIcon = Icons.Rounded.Fingerprint,
            modifier = modifier,
            expanded = model.isExpanded,
            onExpandedChange = onExpandedChange,
            deduplicateFluentVerdict = true,
            headerFacts = {
                TeeCollapsedOverview(model = model)
            },
            footerActions = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    TeeNetworkBanner(model = model)
                    val labels = model.actions.map { action -> action.visibleLabel().resolve() }
                    AdaptiveCardActionGroup(
                        labels = labels,
                        weights = model.actions.map { action ->
                            when (action.id) {
                                TeeFooterActionId.DETAILS -> 0.8f
                                TeeFooterActionId.CERTIFICATES -> 1.2f
                                TeeFooterActionId.RESCAN -> 1f
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        labelStyle = DuckTypography.ActionLabel,
                    ) { index, buttonModifier ->
                        TeeFooterButton(
                            action = model.actions[index],
                            label = labels[index],
                            onClick = onFooterAction,
                            modifier = buttonModifier,
                        )
                    }
                }
            },
        ) {
            if (isFluent) {
                if (fluentStatusRows.isNotEmpty()) {
                    FluentTeeStatusTable(rows = fluentStatusRows)
                }
            } else if (model.highlightSignals.isNotEmpty()) {
                FlowRow(
                    modifier = Modifier.padding(
                        horizontal = adaptiveValue(material = 0.dp, miuix = 12.dp),
                        vertical = 8.dp,
                    ),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    model.highlightSignals.forEach { signal ->
                        TeeHighlightPill(signal = signal)
                    }
                }
            }

            DetectorSectionGroup {
                model.factGroups.forEachIndexed { index, group ->
                    item {
                        TeeFactGroup(
                            group = group,
                            stateKey = "tee-fact-$index",
                            showDivider = index < model.factGroups.lastIndex,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun TeeCollapsedOverview(
    model: TeeCardModel,
) {
    val verdict = model.headerFacts.firstOrNull { it.fact == TeeHeaderFact.VERDICT } ?: return
    val score = model.headerFacts.firstOrNull { it.fact == TeeHeaderFact.SCORE } ?: return
    val tier = model.headerFacts.firstOrNull { it.fact == TeeHeaderFact.TIER } ?: return
    val trust = model.headerFacts.firstOrNull { it.fact == TeeHeaderFact.TRUST } ?: return

    val isFluent = LocalUiMode.current == UiMode.Fluent
    val rkpBadgeLabel = model.visibleCopy().rkpBadgeLabel?.resolve()
    if (isFluent) {
        FluentTeeSummaryGrid(
            verdict = verdict,
            tier = tier,
            score = score,
            trust = trust,
            rkpBadge = rkpBadgeLabel?.let { label ->
                { TeeRkpBadge(label = label, compact = true) }
            },
        )
        return
    }
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        rkpBadgeLabel?.let { label ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
            ) {
                TeeRkpBadge(label = label)
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.Top,
        ) {
            TeeFactPairCard(
                primary = verdict,
                secondary = score,
                modifier = Modifier.weight(1f),
            )
            TeeFactPairCard(
                primary = tier,
                secondary = trust,
                modifier = Modifier.weight(1f),
            )
        }
    }
}

@Composable
private fun TeeRkpBadge(
    label: String,
    modifier: Modifier = Modifier,
    compact: Boolean = false,
) {
    val appearance = rememberStatusAppearance(DetectorStatus.allClear())
    Row(
        modifier = modifier
            .background(color = appearance.tintWash, shape = ShapeTokens.CornerFull)
            .padding(
                start = if (compact) 6.dp else 8.dp,
                end = if (compact) 7.dp else 10.dp,
                top = if (compact) 2.dp else 4.dp,
                bottom = if (compact) 2.dp else 4.dp,
            ),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(if (compact) 3.dp else 5.dp),
    ) {
        DuckIcon(
            imageVector = Icons.Rounded.Verified,
            contentDescription = null,
            tint = appearance.iconTint,
            modifier = Modifier.size(if (compact) 12.dp else 14.dp),
        )
        WrapSafeText(
            text = label,
            style = DuckTypography.Caption,
            color = if (compact) appearance.iconTint else MaterialTheme.colorScheme.onSurface,
        )
    }
}

@Composable
private fun TeeNetworkBanner(model: TeeCardModel) {
    val appearance = rememberStatusAppearance(model.networkState.status)
    val label = model.networkState.visibleLabel().resolve()
    val summary = model.networkState.visibleSummary().resolve()
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(color = DuckTheme.palette.groupedInset, shape = AdaptiveShapeTokens.CornerLarge)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        DuckIcon(
            imageVector = appearance.icon,
            contentDescription = null,
            tint = appearance.iconTint,
            modifier = Modifier.size(20.dp),
        )
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            WrapSafeText(
                text = label,
                style = DuckTypography.CalloutEmphasized,
                color = MaterialTheme.colorScheme.onSurface,
            )
            WrapSafeText(
                text = summary,
                style = DuckTypography.Footnote,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun TeeFooterButton(
    action: TeeFooterActionModel,
    label: String,
    onClick: (TeeFooterActionId) -> Unit,
    modifier: Modifier = Modifier,
    singleLineLabel: Boolean = false,
) {
    DetectorActionButton(
        label = label,
        icon = when (action.id) {
            TeeFooterActionId.DETAILS -> Icons.Rounded.Details
            TeeFooterActionId.CERTIFICATES -> Icons.Rounded.VerifiedUser
            TeeFooterActionId.RESCAN -> Icons.Rounded.Refresh
        },
        onClick = { onClick(action.id) },
        modifier = modifier,
        enabled = action.enabled,
        prominent = action.id == TeeFooterActionId.RESCAN,
        singleLineLabel = singleLineLabel,
    )
}
