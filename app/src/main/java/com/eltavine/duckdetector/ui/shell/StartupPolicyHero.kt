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

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.R
import com.eltavine.duckdetector.core.designsystem.components.DuckPanel
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.ui.components.DuckIcon
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.startup.StartupHeroGlyph
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveContent
import io.github.xiaotong6666.uihelper.adaptive.adaptiveBodyStyle
import io.github.xiaotong6666.uihelper.adaptive.adaptiveContainerContentColor
import io.github.xiaotong6666.uihelper.adaptive.adaptiveSecondaryTextColor
import io.github.xiaotong6666.uihelper.adaptive.adaptiveTitleStyle
import top.yukonga.miuix.kmp.basic.BasicComponent
import top.yukonga.miuix.kmp.basic.Card as MiuixCard
import top.yukonga.miuix.kmp.basic.Text as MiuixText
import top.yukonga.miuix.kmp.theme.MiuixTheme

@Composable
internal fun StartupPolicyHero(
    gateState: StartupGateState,
    resolvedCount: Int,
    totalCount: Int,
    progress: Float,
) {
    val loading = gateState == StartupGateState.LOADING
    val materialHero: @Composable () -> Unit = {
        val colorScheme = MaterialTheme.colorScheme
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 4.dp, bottom = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            StartupHeroGlyph(icon = Icons.Rounded.VerifiedUser)
            WrapSafeText(
                text = stringResource(
                    if (loading) R.string.startup_preparing_title else R.string.startup_before_scan_title,
                ),
                modifier = Modifier.semantics { heading() },
                style = DuckTypography.LargeTitle,
                color = colorScheme.onSurface,
                textAlign = TextAlign.Center,
            )
            WrapSafeText(
                text = stringResource(
                    if (loading) R.string.startup_loading_detail else R.string.startup_intro_detail,
                ),
                style = DuckTypography.Callout,
                color = colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            ResolutionProgress(
                progress = progress,
                modifier = Modifier
                    .padding(top = 10.dp)
                    .widthIn(max = 280.dp)
                    .fillMaxWidth(),
            )
            WrapSafeText(
                text = if (loading) {
                    stringResource(R.string.startup_loading_state)
                } else {
                    stringResource(R.string.startup_progress_resolved, resolvedCount, totalCount)
                },
                style = DuckTypography.Footnote,
                color = colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
        }
    }
    AdaptiveContent(
        miuix = {
            MiuixCard(
                modifier = Modifier.fillMaxWidth(),
                insideMargin = PaddingValues(0.dp),
            ) {
                BasicComponent(
                    title = stringResource(
                        if (loading) R.string.startup_preparing_title else R.string.startup_before_scan_title,
                    ),
                    summary = stringResource(
                        if (loading) R.string.startup_loading_detail else R.string.startup_intro_detail,
                    ),
                    startAction = {
                        DuckIcon(
                            imageVector = Icons.Rounded.VerifiedUser,
                            contentDescription = null,
                            modifier = Modifier.padding(end = 12.dp).size(22.dp),
                            tint = MiuixTheme.colorScheme.onSurface,
                        )
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .semantics { heading() },
                )
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    ResolutionProgress(
                        progress = progress,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    MiuixText(
                        text = if (loading) {
                            stringResource(R.string.startup_loading_state)
                        } else {
                            stringResource(R.string.startup_progress_resolved, resolvedCount, totalCount)
                        },
                        style = MiuixTheme.textStyles.footnote1,
                        color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                    )
                }
            }
        },
        material = materialHero,
        glasmio = materialHero,
        fluent = {
            DuckPanel(
                modifier = Modifier.fillMaxWidth(),
                contentPadding = PaddingValues(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().semantics { heading() },
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    DuckIcon(
                        imageVector = Icons.Rounded.VerifiedUser,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(top = 2.dp).size(20.dp),
                    )
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        WrapSafeText(
                            text = stringResource(
                                if (loading) R.string.startup_preparing_title else R.string.startup_before_scan_title,
                            ),
                            style = adaptiveTitleStyle(DuckTypography.Headline),
                            color = adaptiveContainerContentColor(),
                        )
                        WrapSafeText(
                            text = stringResource(
                                if (loading) R.string.startup_loading_detail else R.string.startup_intro_detail,
                            ),
                            style = adaptiveBodyStyle(DuckTypography.Footnote),
                            color = adaptiveSecondaryTextColor(),
                        )
                    }
                }
                ResolutionProgress(
                    progress = progress,
                    modifier = Modifier.fillMaxWidth(),
                )
                WrapSafeText(
                    text = if (loading) {
                        stringResource(R.string.startup_loading_state)
                    } else {
                        stringResource(R.string.startup_progress_resolved, resolvedCount, totalCount)
                    },
                    style = adaptiveBodyStyle(DuckTypography.Footnote),
                    color = adaptiveSecondaryTextColor(),
                )
            }
        },
    )
}
