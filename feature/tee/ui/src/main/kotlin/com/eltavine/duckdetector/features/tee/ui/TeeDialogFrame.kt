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

package com.eltavine.duckdetector.features.tee.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.theme.ShapeTokens
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSecondaryCopyKey
import com.eltavine.duckdetector.features.tee.ui.copy.resolveTeeCopy
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveContent
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveSurfaceTone
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveTonalSurface
import io.github.xiaotong6666.uihelper.dialog.AdaptiveDetailsDialog
import io.github.xiaotong6666.uihelper.dialog.AdaptiveLazyDetailsDialog
import io.github.xiaotong6666.uihelper.dialog.MiuixGlassDetailsAction
import io.github.xiaotong6666.uihelper.dialog.MiuixGlassDetailsDialog
import io.github.xiaotong6666.uihelper.dialog.isMiuixGlassDetailsDialogActive
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode

internal enum class TeeDialogTone { Low, High, Highest }

/** Match the original Material surfaces in Material mode; use MIUIX squircle cards in MIUIX mode. */
@Composable
internal fun TeeDialogSurface(
    tone: TeeDialogTone,
    modifier: Modifier = Modifier,
    cornerRadius: Dp = 16.dp,
    content: @Composable () -> Unit,
) {
    AdaptiveTonalSurface(
        tone = when (tone) {
            TeeDialogTone.Low -> AdaptiveSurfaceTone.Low
            TeeDialogTone.High -> AdaptiveSurfaceTone.High
            TeeDialogTone.Highest -> AdaptiveSurfaceTone.Highest
        },
        modifier = modifier,
        materialShape = when {
            cornerRadius == 16.dp -> ShapeTokens.CornerExtraLarge
            tone == TeeDialogTone.Highest -> ShapeTokens.CornerLarge
            else -> ShapeTokens.CornerLargeIncreased
        },
        miuixCornerRadius = cornerRadius,
        content = content,
    )
}

@Composable
internal fun TeeDialogFrame(
    show: Boolean,
    title: String,
    subtitle: String,
    icon: ImageVector,
    onDismiss: () -> Unit,
    heroContent: @Composable (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    if (isMiuixGlassDetailsDialogActive()) {
        MiuixGlassDetailsDialog(
            show = show,
            title = title,
            summary = subtitle,
            onDismissRequest = onDismiss,
            maxWidth = 560.dp,
            maxContentHeight = 560.dp,
            actions = {
                MiuixGlassDetailsAction(
                    label = resolveTeeCopy(TeeSecondaryCopyKey.DIALOG_CLOSE),
                    onClick = onDismiss,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
        ) {
            heroContent?.invoke()
            Column(
                modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
                verticalArrangement = Arrangement.spacedBy(12.dp),
                content = content,
            )
        }
        return
    }
    if (LocalUiMode.current == UiMode.Glasmio) {
        AdaptiveLazyDetailsDialog(
            show = show,
            title = title,
            summary = subtitle,
            icon = icon,
            closeLabel = resolveTeeCopy(TeeSecondaryCopyKey.DIALOG_CLOSE),
            onDismiss = onDismiss,
        ) {
            if (heroContent != null) {
                item(key = "snapshot") {
                    Column(Modifier.fillMaxWidth().padding(bottom = 14.dp)) { heroContent() }
                }
            }
            // Keep the report or certificate chain selectable as a single block. The sheet owns scrolling.
            item(key = "body") {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                    content = content,
                )
            }
        }
        return
    }

    AdaptiveDetailsDialog(
        show = show,
        title = title,
        summary = subtitle,
        icon = icon,
        closeLabel = resolveTeeCopy(TeeSecondaryCopyKey.DIALOG_CLOSE),
        onDismiss = onDismiss,
    ) {
        heroContent?.invoke()
        AdaptiveContent(
            material = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f, fill = true)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                    content = content,
                )
            },
            miuix = {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    content = content,
                )
            },
        )
    }
}
