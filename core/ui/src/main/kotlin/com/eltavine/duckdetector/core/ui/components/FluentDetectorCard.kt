/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.core.ui.components

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.SizeTransform
import androidx.compose.animation.core.VisibilityThreshold
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.ui.presentation.StatusAppearance
import com.eltavine.duckdetector.core.ui.presentation.localizeDetectorCopy
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveExpandIcon
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveHorizontalDivider
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveIcon
import io.github.xiaotong6666.uihelper.adaptive.adaptiveBodyStyle
import io.github.xiaotong6666.uihelper.adaptive.adaptiveFootnoteStyle
import io.github.xiaotong6666.uihelper.adaptive.adaptiveHeadlineStyle
import io.github.xiaotong6666.uihelper.fluent.FluentStatusBackgrounds
import io.github.xiaotong6666.uihelper.fluent.FluentControlColors
import io.github.xiaotong6666.uihelper.fluent.fluentDisclosureFeedback

private val FluentBannerShape = RoundedCornerShape(4.dp)
private val FluentChevronButtonShape = RoundedCornerShape(3.dp)

@Composable
internal fun FluentDetectorCardHeader(
    title: String,
    status: DetectorStatus,
    verdict: String,
    leadingIcon: ImageVector,
    leadingBadgeIcon: ImageVector?,
    leadingBadgeAppearance: StatusAppearance,
    leadingBadgeContentDescription: String?,
    isExpanded: Boolean,
    toggleDescription: String,
    headerInteraction: MutableInteractionSource,
    toggleExpanded: () -> Unit,
    onVerdictFullyVisible: ((Boolean) -> Unit)?,
) {
    val pressed by headerInteraction.collectIsPressedAsState()
    val scheme = MaterialTheme.colorScheme
    val chevronHighlight = if (pressed) {
        FluentControlColors.subtlePressed
    } else {
        Color.Transparent
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .fluentDisclosureFeedback(
                interactionSource = headerInteraction,
                expanded = isExpanded,
                onToggle = toggleExpanded,
            )
            .clickable(
                interactionSource = headerInteraction,
                indication = null,
                role = Role.Button,
                onClickLabel = toggleDescription,
                onClick = toggleExpanded,
            )
            .padding(end = 8.dp, top = 9.dp, bottom = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(modifier = Modifier.width(48.dp), contentAlignment = Alignment.Center) {
            AdaptiveIcon(
                imageVector = leadingIcon,
                contentDescription = null,
                modifier = Modifier.size(20.dp),
                tint = scheme.onSurfaceVariant,
            )
            if (leadingBadgeIcon != null) {
                Box(
                    modifier = Modifier
                        .align(Alignment.BottomEnd)
                        .offset(x = (-10).dp, y = 3.dp)
                        .size(12.dp)
                        .background(DuckTheme.palette.groupedSurface, CircleShape)
                        .padding(1.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    AdaptiveIcon(
                        imageVector = leadingBadgeIcon,
                        contentDescription = leadingBadgeContentDescription,
                        modifier = Modifier.size(10.dp),
                        tint = leadingBadgeAppearance.iconTint,
                    )
                }
            }
        }
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(end = 8.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            WrapSafeText(
                text = localizeDetectorCopy(title),
                style = adaptiveHeadlineStyle(MaterialTheme.typography.titleMedium),
                color = scheme.onSurface,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            if (verdict.isNotBlank()) {
                WrapSafeText(
                    text = localizeDetectorCopy(verdict),
                    style = adaptiveFootnoteStyle(MaterialTheme.typography.bodySmall),
                    color = scheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    onTextLayout = onVerdictFullyVisible?.let { onVisibility ->
                        { layout ->
                            onVisibility(
                                layout.lineCount > 0 &&
                                    !layout.hasVisualOverflow &&
                                    (0 until layout.lineCount).none(layout::isLineEllipsized),
                            )
                        }
                    },
                )
            }
        }
        CompactStatusBadge(status = status)
        Spacer(modifier = Modifier.width(4.dp))
        Box(
            modifier = Modifier
                .size(30.dp)
                .clip(FluentChevronButtonShape)
                .background(chevronHighlight),
            contentAlignment = Alignment.Center,
        ) {
            AdaptiveExpandIcon(expanded = isExpanded)
        }
    }
}

@Composable
internal fun FluentDetectorCardBody(
    status: DetectorStatus,
    subtitle: String,
    verdict: String,
    summary: String,
    headerVerdictFullyVisible: Boolean,
    isExpanded: Boolean,
    collapsedOverview: @Composable ColumnScope.() -> Unit,
    headerFacts: @Composable ColumnScope.() -> Unit,
    footerActions: @Composable ColumnScope.() -> Unit,
    content: @Composable ColumnScope.() -> Unit,
) {
    AnimatedContent(
        targetState = isExpanded,
        transitionSpec = {
            (fadeIn(tween(durationMillis = 150)) togetherWith fadeOut(tween(durationMillis = 110)))
                .using(
                    SizeTransform(clip = true) { initialSize, targetSize ->
                        val expanding = targetSize.height > initialSize.height
                        spring(
                            dampingRatio = if (expanding) 0.86f else 0.88f,
                            stiffness = if (expanding) 360f else 400f,
                            visibilityThreshold = IntSize.VisibilityThreshold,
                        )
                    },
                )
        },
        label = "fluentDetectorBody",
    ) { expanded ->
        if (!expanded) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                content = collapsedOverview,
            )
            return@AnimatedContent
        }
        Column(modifier = Modifier.fillMaxWidth()) {
            AdaptiveHorizontalDivider()
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                val headline = verdict.ifBlank { subtitle }
                val supporting = subtitle.takeIf {
                    it.isNotBlank() && it != headline
                }.orEmpty()
                if (supporting.isNotBlank() || (headline.isNotBlank() && headline != verdict)) {
                    FluentVerdictBanner(
                        status = status,
                        headline = fluentBannerHeadline(headline, verdict, headerVerdictFullyVisible),
                        supporting = supporting,
                    )
                }
                headerFacts()
                val noteSummary = summary.takeIf {
                    it.isNotBlank() && it != headline && it != supporting
                }
                if (noteSummary != null) {
                    FluentSummaryNoteBox(status = status, summary = noteSummary)
                }
                content()
                footerActions()
            }
        }
    }
}

internal fun fluentBannerHeadline(headline: String, verdict: String, headerVerdictFullyVisible: Boolean): String =
    if (headerVerdictFullyVisible && headline == verdict) "" else headline

@Composable
private fun fluentSemanticBannerColor(status: DetectorStatus): Color = when (status.severity) {
    DetectionSeverity.DANGER -> FluentStatusBackgrounds.critical
    DetectionSeverity.WARNING -> FluentStatusBackgrounds.caution
    DetectionSeverity.ALL_CLEAR -> FluentStatusBackgrounds.success
    DetectionSeverity.INFO -> DuckTheme.palette.groupedInset
}

@Composable
private fun fluentSemanticNoteTextColor(status: DetectorStatus): Color {
    return when {
        status.severity != DetectionSeverity.INFO -> MaterialTheme.colorScheme.onSurface
        status.infoKind == InfoKind.ERROR -> DuckTheme.palette.critical
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
}

@Composable
private fun FluentSummaryNoteBox(
    status: DetectorStatus,
    summary: String,
) {
    val modifier = if (status.severity == DetectionSeverity.INFO && status.infoKind != InfoKind.ERROR) {
        Modifier.fillMaxWidth().padding(vertical = 4.dp)
    } else {
        Modifier
            .fillMaxWidth()
            .clip(FluentBannerShape)
            .background(fluentSemanticBannerColor(status))
            .padding(horizontal = 12.dp, vertical = 10.dp)
    }
    WrapSafeText(
        text = localizeDetectorCopy(summary),
        modifier = modifier,
        style = adaptiveBodyStyle(MaterialTheme.typography.bodyMedium),
        color = fluentSemanticNoteTextColor(status),
    )
}

@Composable
private fun FluentVerdictBanner(
    status: DetectorStatus,
    headline: String,
    supporting: String,
) {
    val scheme = MaterialTheme.colorScheme
    val bgColor = fluentSemanticBannerColor(status)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(FluentBannerShape)
            .background(bgColor)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        if (headline.isNotBlank()) {
            WrapSafeText(
                text = localizeDetectorCopy(headline),
                style = adaptiveHeadlineStyle(MaterialTheme.typography.titleMedium),
                color = scheme.onSurface,
            )
        }
        if (supporting.isNotBlank()) {
            WrapSafeText(
                text = localizeDetectorCopy(supporting),
                style = adaptiveBodyStyle(MaterialTheme.typography.bodyMedium),
                color = if (status.severity == DetectionSeverity.INFO) scheme.onSurfaceVariant else scheme.onSurface,
            )
        }
    }
}
