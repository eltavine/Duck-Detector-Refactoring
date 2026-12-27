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

import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.add
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import com.eltavine.duckdetector.features.dashboard.presentation.model.ScanHistoryCounts
import com.eltavine.duckdetector.features.dashboard.ui.DashboardTopBarBrandIcon
import io.github.xiaotong6666.uihelper.adaptive.adaptiveVerticalScrollFeedback
import io.github.xiaotong6666.uihelper.chrome.MiuixGlassBackdropHost
import io.github.xiaotong6666.uihelper.chrome.MiuixLargeTitleTopBar
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold as MiuixScaffold
import top.yukonga.miuix.kmp.theme.MiuixTheme

@Composable
internal fun StartupMiuixScaffold(
    title: String,
    history: ScanHistoryCounts,
    modifier: Modifier = Modifier,
    scrollState: ScrollState = rememberScrollState(),
    bottomBar: @Composable () -> Unit = {},
    content: @Composable (viewport: Modifier, innerPadding: PaddingValues) -> Unit,
) {
    val scrollBehavior = MiuixScrollBehavior()
    MiuixGlassBackdropHost { viewportBackdrop ->
        MiuixScaffold(
            modifier = modifier.fillMaxSize(),
            containerColor = MiuixTheme.colorScheme.surface,
            contentWindowInsets = WindowInsets.systemBars
                .add(WindowInsets.displayCutout)
                .only(WindowInsetsSides.Horizontal),
            topBar = {
                MiuixLargeTitleTopBar(
                    title = title,
                    scrollBehavior = scrollBehavior,
                    expandedLeadingContent = { DashboardTopBarBrandIcon(history) },
                )
            },
            bottomBar = bottomBar,
        ) { innerPadding ->
            // Record the viewport before scrolling so both bars sample the visible document.
            val viewport = Modifier
                .fillMaxSize()
                .then(viewportBackdrop)
                .nestedScroll(scrollBehavior.nestedScrollConnection)
                .adaptiveVerticalScrollFeedback()
                .verticalScroll(scrollState, overscrollEffect = null)
            content(viewport, innerPadding)
        }
    }
}
