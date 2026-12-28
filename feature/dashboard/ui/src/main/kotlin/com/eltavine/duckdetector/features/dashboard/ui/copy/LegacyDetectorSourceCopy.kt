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

package com.eltavine.duckdetector.features.dashboard.ui.copy

import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextOverflow
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.localizeDetectorCopy

/**
 * Transitional boundary for DETECTOR-sourced finding text.
 *
 * A DETECTOR finding's title, headline and detail are canonical strings published by another
 * detector through the shared DetectorSummary/DetectorHeadline contract. That contract does not
 * carry typed copy yet, so these three strings keep the existing legacy lookup; once the shared
 * headline exposes typed copy they can move into DashboardCopyCatalog with the rest of the card.
 *
 * Only DETECTOR-sourced text belongs in this scope. Dashboard-owned labels, overview and
 * status/overview findings resolve through the dashboard catalog under DashboardOwnedCopy.
 */
@Composable
internal fun DetectorSourceLegacyScope(content: @Composable () -> Unit) {
    CompositionLocalProvider(
        LocalDetectorCopyScope provides DetectorCopyScope.Legacy,
        content = content,
    )
}

/**
 * Legacy exact-string lookup for one DETECTOR-sourced text passed as a plain string. Call only
 * inside [DetectorSourceLegacyScope].
 */
@Composable
internal fun legacyDetectorSourceText(text: String): String = localizeDetectorCopy(text)

/** Renders one DETECTOR-sourced text slot through the legacy lookup without a second lookup. */
@Composable
internal fun LegacyDetectorSourceText(
    text: String,
    style: TextStyle,
    color: Color,
    modifier: Modifier = Modifier,
    maxLines: Int = Int.MAX_VALUE,
    overflow: TextOverflow = TextOverflow.Clip,
) {
    WrapSafeText(
        text = legacyDetectorSourceText(text),
        modifier = modifier,
        style = style,
        color = color,
        maxLines = maxLines,
        overflow = overflow,
        localize = false,
    )
}
