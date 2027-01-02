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

package com.eltavine.duckdetector.core.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveIcon
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveInfiniteProgressIndicator
import androidx.compose.material3.Badge
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.ui.R
import com.eltavine.duckdetector.core.ui.presentation.StatusAppearance
import com.eltavine.duckdetector.core.ui.presentation.rememberStatusAppearance
import io.github.xiaotong6666.uihelper.common.StatusTag
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveContent
import io.github.xiaotong6666.uihelper.glasmio.GlasmioContentText
import io.github.xiaotong6666.uihelper.glasmio.GlasmioStatusSummary
import io.github.neoruaa.glasmio.core.IosTextStyle
import io.github.xiaotong6666.uihelper.adaptive.adaptivePrimaryColor
import io.github.xiaotong6666.uihelper.adaptive.adaptiveErrorColor
import io.github.xiaotong6666.uihelper.adaptive.adaptiveSecondaryTextColor

/** Compact MIUIX status label shared by detector cards and summary rows. */
@Composable
public fun MiuixStatusLabel(
    status: DetectorStatus,
    label: String,
    modifier: Modifier = Modifier,
) {
    MiuixStatusLabel(status.severity, status.infoKind, label, modifier)
}

@Composable
private fun MiuixStatusLabel(
    severity: DetectionSeverity,
    infoKind: InfoKind?,
    label: String,
    modifier: Modifier,
) {
    val appearance = rememberStatusAppearance(severity, infoKind)
    val background = when (severity) {
        DetectionSeverity.DANGER -> adaptiveErrorColor()
        DetectionSeverity.WARNING, DetectionSeverity.ALL_CLEAR -> appearance.iconTint
        // A failed probe keeps its critical tint so it cannot pass for supporting information.
        DetectionSeverity.INFO -> if (infoKind == InfoKind.ERROR) appearance.iconTint else adaptivePrimaryColor()
    }
    // Keep severity-specific fills; every MIUIX status label uses opaque white text.
    val foreground = homeStatusLabelTextColor()
    StatusTag(
        label = label,
        modifier = modifier,
        backgroundColor = background,
        contentColor = foreground,
    )
}

internal fun homeStatusLabelTextColor(): Color = Color.White

@Composable
public fun StatusBadge(
    status: DetectorStatus,
    modifier: Modifier = Modifier,
) {
    val appearance = rememberStatusAppearance(status)
    AdaptiveContent(
        miuix = {
            Column(
                modifier = modifier.widthIn(max = 220.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                MiuixStatusLabel(status = status, label = appearance.label)
                appearance.metaLabel?.let { label ->
                    WrapSafeText(
                        text = label,
                        style = DuckTypography.PanelCaption,
                        color = adaptiveSecondaryTextColor(),
                    )
                }
            }
        },
        glasmio = {
            GlasmioStatusSummary(
                label = appearance.label,
                icon = appearance.icon,
                tint = appearance.iconTint,
                modifier = modifier,
                supportingText = appearance.metaLabel,
            )
        },
        fluent = {
            val shape = RoundedCornerShape(4.dp)
            Column(
                modifier = modifier
                    .widthIn(max = 220.dp)
                    .background(color = appearance.tintWash, shape = shape)
                    .padding(horizontal = 10.dp, vertical = 7.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    AdaptiveIcon(
                        imageVector = appearance.icon,
                        contentDescription = null,
                        tint = appearance.iconTint,
                        modifier = Modifier.size(16.dp),
                    )
                    WrapSafeText(
                        text = appearance.label,
                        style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold),
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }
                appearance.metaLabel?.let { metaLabel ->
                    WrapSafeText(
                        text = metaLabel,
                        style = DuckTypography.PanelCaption,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        },
        material = {
            val containerColor = appearance.tintWash
            val contentColor = appearance.iconTint
            Column(
                modifier = modifier
                    .widthIn(max = 220.dp)
                    .background(color = containerColor, shape = MaterialTheme.shapes.medium)
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    AdaptiveIcon(
                        imageVector = appearance.icon,
                        contentDescription = null,
                        tint = contentColor,
                        modifier = Modifier.size(18.dp),
                    )
                    WrapSafeText(
                        text = appearance.label,
                        style = DuckTypography.CalloutEmphasized,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }
                appearance.metaLabel?.let { metaLabel ->
                    WrapSafeText(
                        text = metaLabel,
                        style = DuckTypography.PanelCaption,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        },
    )
}

@Composable
internal fun CheckingBadge() {
    val color = adaptivePrimaryColor()
    Badge(containerColor = color.copy(alpha = 0.12f), contentColor = color) {
        AdaptiveInfiniteProgressIndicator(
            modifier = Modifier.padding(start = 4.dp).clearAndSetSemantics {},
            size = 14.dp,
            materialStrokeWidth = 2.dp,
        )
        Text(
            text = stringResource(R.string.status_checking),
            modifier = Modifier.padding(4.dp),
            style = MaterialTheme.typography.labelSmallEmphasized,
        )
    }
}

@Composable
public fun CompactStatusBadge(
    status: DetectorStatus,
    modifier: Modifier = Modifier,
) {
    val appearance = rememberStatusAppearance(status)
    AdaptiveContent(
        miuix = {
            MiuixStatusLabel(status = status, label = appearance.label, modifier = modifier)
        },
        glasmio = {
            GlasmioContentText(
                text = appearance.label,
                role = IosTextStyle.Caption1,
                modifier = modifier,
                color = appearance.iconTint,
            )
        },
        fluent = {
            val shape = RoundedCornerShape(3.dp)
            Row(
                modifier = modifier
                    .background(color = appearance.tintWash, shape = shape)
                    .padding(horizontal = 7.dp, vertical = 3.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                AdaptiveIcon(
                    imageVector = appearance.icon,
                    contentDescription = null,
                    tint = appearance.iconTint,
                    modifier = Modifier.size(13.dp),
                )
                WrapSafeText(
                    text = appearance.label,
                    style = MaterialTheme.typography.labelSmall.copy(
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold,
                    ),
                    color = fluentStatusLabelColor(status.severity, status.infoKind, appearance.iconTint),
                    maxLines = 1,
                    overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                )
            }
        },
        material = {
            val containerColor = appearance.tintWash
            val contentColor = appearance.iconTint
            Row(
                modifier = modifier
                    .background(color = containerColor, shape = MaterialTheme.shapes.extraSmall)
                    .padding(horizontal = 8.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                AdaptiveIcon(
                    imageVector = appearance.icon,
                    contentDescription = null,
                    tint = contentColor,
                    modifier = Modifier.size(14.dp),
                )
                WrapSafeText(
                    text = appearance.label,
                    style = MaterialTheme.typography.labelSmallEmphasized,
                    color = contentColor,
                )
            }
        },
    )
}

@Composable
public fun AdaptiveSeverityTag(
    status: DetectorStatus,
    label: String,
    modifier: Modifier = Modifier,
) {
    AdaptiveSeverityTag(status.severity, status.infoKind, label, modifier)
}

/**
 * Renders a severity tag from typed domain values. Used where the verdict cannot be carried by a
 * [DetectorStatus] instance because its constructor may be intercepted.
 */
@Composable
public fun AdaptiveSeverityTag(
    severity: DetectionSeverity,
    infoKind: InfoKind?,
    label: String,
    modifier: Modifier = Modifier,
) {
    AdaptiveContent(
        miuix = { MiuixStatusLabel(severity, infoKind, label, modifier) },
        glasmio = {
            GlasmioContentText(
                text = label,
                role = IosTextStyle.Caption1,
                modifier = modifier,
                color = rememberStatusAppearance(severity, infoKind).iconTint,
            )
        },
        fluent = {
            val appearance = rememberStatusAppearance(severity, infoKind)
            val shape = RoundedCornerShape(3.dp)
            Box(
                modifier = modifier
                    .background(appearance.tintWash, shape)
                    .padding(horizontal = 6.dp, vertical = 2.dp),
            ) {
                Text(
                    text = label,
                    color = fluentStatusLabelColor(severity, infoKind, appearance.iconTint),
                    style = MaterialTheme.typography.labelSmall.copy(
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                    ),
                    maxLines = 1,
                    overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                )
            }
        },
        material = { MaterialSeverityTag(rememberStatusAppearance(severity, infoKind), label, modifier) },
    )
}

@Composable
private fun fluentStatusLabelColor(severity: DetectionSeverity, infoKind: InfoKind?, iconTint: Color): Color =
    if (severity == DetectionSeverity.INFO && infoKind != InfoKind.ERROR) {
        MaterialTheme.colorScheme.onSurfaceVariant
    } else {
        iconTint
    }

/** Compact Material tonal tag using the shared detector status palette. */
@Composable
public fun MaterialSeverityTag(
    status: DetectorStatus,
    label: String,
    modifier: Modifier = Modifier,
) {
    MaterialSeverityTag(rememberStatusAppearance(status), label, modifier)
}

@Composable
private fun MaterialSeverityTag(appearance: StatusAppearance, label: String, modifier: Modifier) {
    val containerColor = appearance.tintWash
    val contentColor = appearance.iconTint
    Box(
        modifier = modifier
            .background(containerColor, MaterialTheme.shapes.extraSmall)
            .padding(horizontal = 8.dp, vertical = 4.dp),
    ) {
        Text(label, color = contentColor, style = MaterialTheme.typography.labelSmallEmphasized)
    }
}
