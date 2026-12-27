/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.ui.shell

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.components.DuckPanel
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import io.github.xiaotong6666.uihelper.adaptive.adaptiveBodyStyle
import io.github.xiaotong6666.uihelper.adaptive.adaptiveContainerContentColor
import io.github.xiaotong6666.uihelper.adaptive.adaptiveSecondaryTextColor
import io.github.xiaotong6666.uihelper.adaptive.adaptiveTitleStyle
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode
import top.yukonga.miuix.kmp.basic.BasicComponent

@Composable
internal fun StartupChoicePanel(
    icon: ImageVector,
    title: String,
    summary: String,
    choices: @Composable () -> Unit,
) {
    if (LocalUiMode.current == UiMode.Miuix) {
        DuckPanel {
            BasicComponent(
                title = title,
                summary = summary,
                startAction = { StartupPolicyIcon(icon) },
            )
            choices()
        }
        return
    }
    val fluent = LocalUiMode.current == UiMode.Fluent
    DuckPanel(
        modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(if (fluent) 14.dp else 18.dp),
        verticalArrangement = Arrangement.spacedBy(if (fluent) 10.dp else 14.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(if (fluent) 10.dp else 12.dp),
        ) {
            StartupPolicyIcon(icon)
            WrapSafeText(
                text = title,
                style = adaptiveTitleStyle(DuckTypography.Headline),
                color = adaptiveContainerContentColor(),
            )
        }
        WrapSafeText(
            text = summary,
            style = adaptiveBodyStyle(DuckTypography.Footnote),
            color = adaptiveSecondaryTextColor(),
        )
        choices()
    }
}
