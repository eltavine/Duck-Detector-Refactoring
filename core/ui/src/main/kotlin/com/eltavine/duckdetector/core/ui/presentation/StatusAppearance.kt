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

package com.eltavine.duckdetector.core.ui.presentation

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.TipsAndUpdates
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.ui.R
import io.github.xiaotong6666.uihelper.fluent.FluentStatusBackgrounds
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode

@Immutable
public data class StatusAppearance(
    val label: String,
    val metaLabel: String?,
    val icon: ImageVector,
    val iconTint: Color,
    private val backgroundTint: Color = Color.Unspecified,
) {
    /** A semantic status fill, or the historical translucent tint on other skins. */
    val tintWash: Color get() = if (backgroundTint == Color.Unspecified) {
        iconTint.copy(alpha = 0.14f)
    } else {
        backgroundTint
    }
}

@Composable
public fun fluentStatusBackground(status: DetectorStatus): Color =
    fluentStatusBackground(status.severity, status.infoKind)

/** Typed counterpart for callers whose verdict was computed outside [DetectorStatus]. */
@Composable
private fun fluentStatusBackground(severity: DetectionSeverity, infoKind: InfoKind?): Color = when (severity) {
    DetectionSeverity.DANGER -> FluentStatusBackgrounds.critical
    DetectionSeverity.WARNING -> FluentStatusBackgrounds.caution
    DetectionSeverity.ALL_CLEAR -> FluentStatusBackgrounds.success
    DetectionSeverity.INFO -> if (infoKind == InfoKind.ERROR) {
        FluentStatusBackgrounds.critical
    } else {
        FluentStatusBackgrounds.neutral
    }
}

@Composable
public fun rememberStatusAppearance(status: DetectorStatus): StatusAppearance =
    rememberStatusAppearance(status.severity, status.infoKind)

/** Typed counterpart for a verdict computed directly from domain values. */
@Composable
internal fun rememberStatusAppearance(severity: DetectionSeverity, infoKind: InfoKind?): StatusAppearance {
    val palette = DuckTheme.palette
    val backgroundTint = if (LocalUiMode.current == UiMode.Fluent) {
        fluentStatusBackground(severity, infoKind)
    } else {
        Color.Unspecified
    }
    val infoLabel = stringResource(R.string.status_info)
    val infoErrorLabel = stringResource(R.string.status_info_error)
    val infoSupportLabel = stringResource(R.string.status_info_support)
    val allClearLabel = stringResource(R.string.status_all_clear)
    val warningLabel = stringResource(R.string.status_warning)
    val dangerLabel = stringResource(R.string.status_danger)

    return when (severity) {
        DetectionSeverity.INFO -> {
            val isError = infoKind == InfoKind.ERROR

            StatusAppearance(
                label = infoLabel,
                metaLabel = if (isError) infoErrorLabel else infoSupportLabel,
                icon = if (isError) Icons.Rounded.ErrorOutline else Icons.Rounded.TipsAndUpdates,
                iconTint = if (isError) palette.critical else palette.neutral,
                backgroundTint = backgroundTint,
            )
        }

        DetectionSeverity.ALL_CLEAR -> StatusAppearance(
            label = allClearLabel,
            metaLabel = null,
            icon = Icons.Rounded.Verified,
            iconTint = palette.positive,
            backgroundTint = backgroundTint,
        )

        DetectionSeverity.WARNING -> StatusAppearance(
            label = warningLabel,
            metaLabel = null,
            icon = Icons.Rounded.Warning,
            iconTint = palette.caution,
            backgroundTint = backgroundTint,
        )

        DetectionSeverity.DANGER -> StatusAppearance(
            label = dangerLabel,
            metaLabel = null,
            icon = Icons.Rounded.GppBad,
            iconTint = palette.critical,
            backgroundTint = backgroundTint,
        )
    }
}
