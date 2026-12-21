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

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DisplaySettings
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.ui.components.DuckIcon
import io.github.xiaotong6666.uihelper.miuix.primitive.MiuixOs4SingleChoiceTabs
import io.github.xiaotong6666.uihelper.mode.LocalMiuixVisualStyle
import io.github.xiaotong6666.uihelper.mode.MiuixVisualStyle
import io.github.xiaotong6666.uihelper.mode.isMiuixOs4Supported
import top.yukonga.miuix.kmp.basic.BasicComponent
import top.yukonga.miuix.kmp.basic.BasicComponentDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.CardDefaults
import top.yukonga.miuix.kmp.theme.MiuixTheme

@Composable
internal fun StartupMiuixUiStyleChoices(
    title: String,
    description: String,
    labels: List<String>,
    selectedIndex: Int,
    onSelectedIndexChange: (Int) -> Unit,
) {
    if (labels.isEmpty()) return

    val cardColors = CardDefaults.defaultColors()
    val glassPreview = LocalMiuixVisualStyle.current == MiuixVisualStyle.Os4 && isMiuixOs4Supported()
    val defaultMargin = BasicComponentDefaults.InsideMargin
    val captionMargin = if (glassPreview) {
        val direction = LocalLayoutDirection.current
        PaddingValues(
            start = defaultMargin.calculateStartPadding(direction),
            top = defaultMargin.calculateTopPadding(),
            end = defaultMargin.calculateEndPadding(direction),
            bottom = (defaultMargin.calculateBottomPadding() - 4.dp).coerceAtLeast(0.dp),
        )
    } else {
        defaultMargin
    }
    Card(
        modifier = Modifier.fillMaxWidth(),
        insideMargin = PaddingValues(0.dp),
        colors = cardColors,
    ) {
        BasicComponent(
            title = title,
            summary = description,
            insideMargin = captionMargin,
            startAction = {
                DuckIcon(
                    imageVector = Icons.Rounded.DisplaySettings,
                    contentDescription = null,
                    tint = MiuixTheme.colorScheme.onSurface,
                    modifier = Modifier.padding(end = 12.dp).size(22.dp),
                )
            },
        )
        MiuixOs4SingleChoiceTabs(
            labels = labels,
            selectedIndex = selectedIndex,
            onSelectedIndexChange = onSelectedIndexChange,
            substrateColor = cardColors.color,
            modifier = Modifier.padding(bottom = 12.dp),
            fallbackModifier = Modifier.padding(horizontal = 12.dp),
            glassHorizontalInset = 6.dp,
        )
    }
}
