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

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.VisibilityThreshold
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.ui.presentation.StatusAppearance
import com.eltavine.duckdetector.core.ui.presentation.localizeDetectorCopy
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveExpandIcon
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveIcon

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
) {
    val pressed by headerInteraction.collectIsPressedAsState()
    val scheme = MaterialTheme.colorScheme
    val chevronHighlight = if (pressed) {
        scheme.onSurface.copy(alpha = 0.08f)
    } else {
        Color.Transparent
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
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
                style = MaterialTheme.typography.titleMedium.copy(
                    fontSize = 14.5.sp,
                    lineHeight = 19.sp,
                    fontWeight = FontWeight.SemiBold,
                ),
                color = scheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (verdict.isNotBlank()) {
                WrapSafeText(
                    text = localizeDetectorCopy(verdict),
                    style = MaterialTheme.typography.bodySmall.copy(
                        fontSize = 12.5.sp,
                        lineHeight = 17.sp,
                    ),
                    color = scheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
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
    isExpanded: Boolean,
    headerFacts: @Composable ColumnScope.() -> Unit,
    footerActions: @Composable ColumnScope.() -> Unit,
    content: @Composable ColumnScope.() -> Unit,
) {
    AnimatedVisibility(
        visible = isExpanded,
        enter = expandVertically(
            animationSpec = spring(
                dampingRatio = 0.86f,
                stiffness = 360f,
                visibilityThreshold = IntSize.VisibilityThreshold,
            ),
            expandFrom = Alignment.Top,
        ) + fadeIn(animationSpec = tween(durationMillis = 150)),
        exit = shrinkVertically(
            animationSpec = spring(
                dampingRatio = 0.88f,
                stiffness = 400f,
                visibilityThreshold = IntSize.VisibilityThreshold,
            ),
            shrinkTowards = Alignment.Top,
        ) + fadeOut(animationSpec = tween(durationMillis = 110)),
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            HorizontalDivider(
                thickness = 0.8.dp,
                color = DuckTheme.palette.separator,
            )
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                val bannerHeadline = verdict.ifBlank { subtitle }
                val bannerDetail = summary.ifBlank {
                    if (verdict.isNotBlank()) subtitle else ""
                }
                if (bannerDetail.isNotBlank() || (bannerHeadline.isNotBlank() && bannerHeadline != verdict)) {
                    FluentVerdictBanner(
                        status = status,
                        headline = bannerHeadline,
                        detail = bannerDetail,
                    )
                }
                headerFacts()
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    content = content,
                )
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    content = footerActions,
                )
            }
        }
    }
}

@Composable
private fun FluentVerdictBanner(
    status: DetectorStatus,
    headline: String,
    detail: String,
) {
    val scheme = MaterialTheme.colorScheme
    val isDark = scheme.background.luminance() < 0.5f
    val palette = DuckTheme.palette
    val (bgColor, borderColor) = when (status.severity) {
        DetectionSeverity.DANGER -> if (isDark) {
            Color(0xFF392527) to palette.critical.copy(alpha = 0.30f)
        } else {
            Color(0xFFFDECEC) to palette.critical.copy(alpha = 0.25f)
        }
        DetectionSeverity.WARNING -> if (isDark) {
            Color(0xFF35291E) to palette.caution.copy(alpha = 0.30f)
        } else {
            Color(0xFFFFF3E6) to palette.caution.copy(alpha = 0.28f)
        }
        DetectionSeverity.ALL_CLEAR -> if (isDark) {
            Color(0xFF1F3024) to palette.positive.copy(alpha = 0.28f)
        } else {
            Color(0xFFE7F6E8) to palette.positive.copy(alpha = 0.25f)
        }
        DetectionSeverity.INFO -> palette.groupedInset to palette.separator
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(FluentBannerShape)
            .background(bgColor)
            .border(BorderStroke(0.8.dp, borderColor), FluentBannerShape)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        if (headline.isNotBlank()) {
            WrapSafeText(
                text = localizeDetectorCopy(headline),
                style = MaterialTheme.typography.titleMedium.copy(
                    fontSize = 14.sp,
                    lineHeight = 20.sp,
                    fontWeight = FontWeight.SemiBold,
                ),
                color = scheme.onSurface,
            )
        }
        if (detail.isNotBlank()) {
            WrapSafeText(
                text = localizeDetectorCopy(detail),
                style = MaterialTheme.typography.bodySmall.copy(
                    fontSize = 12.5.sp,
                    lineHeight = 18.sp,
                ),
                color = scheme.onSurfaceVariant,
            )
        }
    }
}
