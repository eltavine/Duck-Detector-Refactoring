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

package com.eltavine.duckdetector.features.settings.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.Tag
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.ListItemShapes
import androidx.compose.material3.LocalTextStyle
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.ui.R as CoreUiR
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.copyPlainTextToClipboard
import com.eltavine.duckdetector.core.ui.presentation.formatBuildTimeUtc
import com.eltavine.duckdetector.features.settings.ui.R
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveExpandIcon
import io.github.xiaotong6666.uihelper.adaptive.FluentSettingsExpander
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode

@Composable
internal fun VersionItem(
    versionName: String,
    versionCode: Int,
    expanded: Boolean,
    onExpandedChange: (Boolean) -> Unit,
    shapes: ListItemShapes,
) {
    val toggleLabel = stringResource(
        if (expanded) CoreUiR.string.card_collapse else CoreUiR.string.card_expand,
    )
    val toggle = { onExpandedChange(!expanded) }
    SettingsItem(
        headline = stringResource(R.string.about_label_version),
        index = 1,
        shapes = shapes,
        // SegmentedListItem takes no click label, so the row's click action is restated with one.
        modifier = Modifier.semantics {
            onClick(label = toggleLabel) {
                toggle()
                true
            }
        },
        onClick = toggle,
        leadingContent = { AboutLeadingIcon(icon = Icons.Rounded.Info) },
        supportingContent = {
            WrapSafeText(text = stringResource(R.string.about_value_version, versionName, versionCode))
        },
        trailingContent = {
            AdaptiveExpandIcon(
                expanded = expanded,
                contentDescription = toggleLabel,
            )
        },
    )
}

@Composable
internal fun FluentVersionExpander(
    versionName: String,
    versionCode: Int,
    expanded: Boolean,
    onExpandedChange: (Boolean) -> Unit,
    content: @Composable ColumnScope.() -> Unit,
) {
    val toggleLabel = stringResource(
        if (expanded) CoreUiR.string.card_collapse else CoreUiR.string.card_expand,
    )
    FluentSettingsExpander(
        title = stringResource(R.string.about_label_version),
        caption = stringResource(R.string.about_value_version, versionName, versionCode),
        expanded = expanded,
        onExpandedChange = onExpandedChange,
        toggleLabel = toggleLabel,
        icon = { AboutLeadingIcon(icon = Icons.Rounded.Info) },
        content = content,
    )
}

/** The build time, build hash and copy rows, at [firstIndex] of a group of [count] rows. */
@Composable
internal fun BuildDetailItems(
    versionName: String,
    versionCode: Int,
    buildTimeUtc: String,
    buildHash: String,
    firstIndex: Int,
    count: Int,
) {
    val context = LocalContext.current
    val buildTime = formatBuildTimeUtc(buildTimeUtc)
    val clipboardLabel = stringResource(R.string.about_clipboard_label)
    val clipboardText = listOf(
        stringResource(R.string.about_clipboard_version_line, versionName, versionCode),
        stringResource(R.string.about_clipboard_build_time_line, buildTime),
        stringResource(R.string.about_clipboard_build_hash_line, buildHash),
    ).joinToString(separator = "\n")
    val copyConfirmation = stringResource(R.string.about_copy_toast)

    // These rows already belong to the surrounding native settings group.
    // Preserve Material's segmented spacing without drawing a nested Glasmio surface.
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(
            if (LocalUiMode.current == UiMode.Material) ListItemDefaults.SegmentedGap else 0.dp,
        ),
    ) {
        SettingsItem(
            headline = stringResource(R.string.about_label_build_time),
            index = firstIndex,
            shapes = settingsItemShapes(index = firstIndex, count = count),
            leadingContent = { AboutLeadingIcon(icon = Icons.Rounded.Schedule) },
            supportingContent = {
                WrapSafeText(text = stringResource(R.string.about_value_build_time, buildTime))
            },
        )
        SettingsItem(
            headline = stringResource(R.string.about_label_build_hash),
            index = firstIndex + 1,
            shapes = settingsItemShapes(index = firstIndex + 1, count = count),
            leadingContent = { AboutLeadingIcon(icon = Icons.Rounded.Tag) },
            supportingContent = {
                WrapSafeText(
                    text = buildHash,
                    style = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace),
                )
            },
        )
        SettingsItem(
            headline = stringResource(R.string.about_label_copy_build_info),
            index = firstIndex + 2,
            shapes = settingsItemShapes(index = firstIndex + 2, count = count),
            onClick = {
                copyPlainTextToClipboard(context, clipboardLabel, clipboardText, copyConfirmation)
            },
            leadingContent = { AboutLeadingIcon(icon = Icons.Rounded.ContentCopy) },
            supportingContent = {
                WrapSafeText(text = stringResource(R.string.about_copy_build_info_summary))
            },
        )
    }
}
