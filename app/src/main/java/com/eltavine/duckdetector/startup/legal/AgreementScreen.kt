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

package com.eltavine.duckdetector.startup.legal

import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.add
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.LargeFlexibleTopAppBar
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.R
import com.eltavine.duckdetector.core.designsystem.theme.DuckDetectorTheme
import com.eltavine.duckdetector.features.dashboard.presentation.model.ScanHistoryCounts
import com.eltavine.duckdetector.features.dashboard.ui.DashboardTopBarBrandIcon
import com.eltavine.duckdetector.ui.shell.StartupMiuixTopBar
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveContent
import io.github.xiaotong6666.uihelper.adaptive.adaptiveVerticalScrollFeedback
import io.github.xiaotong6666.uihelper.chrome.AdaptiveGlasmioLargeTitle
import io.github.xiaotong6666.uihelper.chrome.GlasmioCollapsingPage
import io.github.xiaotong6666.uihelper.material.scaffold.ExpressiveScaffold
import io.github.xiaotong6666.uihelper.material.scaffold.expressiveTopAppBarColors
import io.github.xiaotong6666.uihelper.material.scaffold.materialTopBarEdgeToEdgeInsets
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode
import kotlinx.coroutines.delay
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold as MiuixScaffold
import top.yukonga.miuix.kmp.theme.MiuixTheme

@Composable
fun AgreementScreen(
    onAgree: () -> Unit,
    history: ScanHistoryCounts = ScanHistoryCounts(),
    modifier: Modifier = Modifier,
) {
    val body: @Composable (Modifier) -> Unit = { bodyModifier ->
        AgreementScreenBody(
            onAgree = onAgree,
            history = history,
            modifier = bodyModifier,
        )
    }
    if (LocalUiMode.current == UiMode.Fluent) {
        DuckDetectorTheme(uiMode = UiMode.Glasmio.supportedOrFallback()) {
            Surface(modifier = modifier.fillMaxSize()) {
                body(Modifier.fillMaxSize())
            }
        }
    } else {
        body(modifier)
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun AgreementScreenBody(
    onAgree: () -> Unit,
    history: ScanHistoryCounts,
    modifier: Modifier = Modifier,
) {
    var countdown by remember { mutableIntStateOf(30) }
    val timerComplete = countdown <= 0
    val (num1, num2, isAddition) = remember {
        val a = (10..99).random()
        val b = (1..minOf(a, 99 - a)).random()
        val add = listOf(true, false).random()
        Triple(a, b, add)
    }
    val correctAnswer = remember(num1, num2, isAddition) {
        if (isAddition) num1 + num2 else num1 - num2
    }
    // Kept only for the lifetime of the composition, like the numbers and the countdown it goes with.
    val answerState = remember { TextFieldState() }
    val userAnswer = answerState.text.toString()
    val isCheatCode = userAnswer == "196912"
    val mathCorrect = userAnswer.toIntOrNull() == correctAnswer || isCheatCode
    val scrollState = rememberScrollState()
    val isScrolledToBottom by remember {
        derivedStateOf {
            val maxScroll = scrollState.maxValue
            maxScroll > 0 && scrollState.value >= maxScroll - 50
        }
    }
    val canProceed = isCheatCode || (timerComplete && mathCorrect && isScrolledToBottom)
    val buttonScale by animateFloatAsState(
        targetValue = if (canProceed) 1f else 0.96f,
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioMediumBouncy,
            stiffness = Spring.StiffnessLow,
        ),
        label = "agreement_button_scale",
    )
    var showContent by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        showContent = true
    }

    LaunchedEffect(Unit) {
        while (countdown > 0) {
            delay(1_000L)
            countdown -= 1
        }
    }

    AdaptiveContent(
        miuix = {
            val scrollBehavior = MiuixScrollBehavior()
            MiuixScaffold(
                modifier = modifier.fillMaxSize(),
                containerColor = MiuixTheme.colorScheme.surface,
                contentWindowInsets = WindowInsets.systemBars
                    .add(WindowInsets.displayCutout)
                    .only(WindowInsetsSides.Horizontal),
                topBar = {
                    StartupMiuixTopBar(
                        title = stringResource(R.string.user_agreement),
                        scrollBehavior = scrollBehavior,
                        history = history,
                    )
                },
                bottomBar = {
                    AgreementConsentPanel(
                        countdown = countdown,
                        timerComplete = timerComplete,
                        num1 = num1,
                        num2 = num2,
                        isAddition = isAddition,
                        answerState = answerState,
                        mathCorrect = mathCorrect,
                        isScrolledToBottom = isScrolledToBottom,
                        canProceed = canProceed,
                        buttonScale = buttonScale,
                        onAgree = onAgree,
                        onContentHeightChanged = {},
                    )
                },
            ) { innerPadding ->
                AgreementDocument(
                    showContent = showContent,
                    modifier = Modifier
                        .fillMaxSize()
                        .nestedScroll(scrollBehavior.nestedScrollConnection)
                        .adaptiveVerticalScrollFeedback()
                        .verticalScroll(scrollState, overscrollEffect = null),
                    contentPadding = innerPadding,
                    horizontalPadding = 12.dp,
                    topPadding = 12.dp,
                    bottomPadding = 20.dp,
                    spacing = 12.dp,
                )
            }
        },
        material = {
            val scrollBehavior = TopAppBarDefaults.exitUntilCollapsedScrollBehavior()
            ExpressiveScaffold(
                modifier = modifier
                    .fillMaxSize()
                    .nestedScroll(scrollBehavior.nestedScrollConnection),
                topBar = {
                    LargeFlexibleTopAppBar(
                        title = {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                DashboardTopBarBrandIcon(history)
                                Spacer(modifier = Modifier.size(10.dp))
                                Text(text = stringResource(R.string.user_agreement))
                            }
                        },
                        colors = expressiveTopAppBarColors(),
                        scrollBehavior = scrollBehavior,
                        windowInsets = materialTopBarEdgeToEdgeInsets(),
                    )
                },
                bottomBar = {
                    AgreementConsentPanel(
                        countdown = countdown,
                        timerComplete = timerComplete,
                        num1 = num1,
                        num2 = num2,
                        isAddition = isAddition,
                        answerState = answerState,
                        mathCorrect = mathCorrect,
                        isScrolledToBottom = isScrolledToBottom,
                        canProceed = canProceed,
                        buttonScale = buttonScale,
                        onAgree = onAgree,
                        onContentHeightChanged = {},
                    )
                },
            ) { innerPadding ->
                AgreementDocument(
                    showContent = showContent,
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(scrollState),
                    contentPadding = innerPadding,
                    horizontalPadding = 16.dp,
                    topPadding = 16.dp,
                    bottomPadding = 24.dp,
                    spacing = 16.dp,
                )
            }
        },
        glasmio = {
            GlasmioCollapsingPage(
                title = stringResource(R.string.user_agreement),
                state = scrollState,
                modifier = modifier.fillMaxSize(),
                leadingContent = { DashboardTopBarBrandIcon(history) },
                bottomBar = {
                    AgreementConsentPanel(
                        countdown = countdown,
                        timerComplete = timerComplete,
                        num1 = num1,
                        num2 = num2,
                        isAddition = isAddition,
                        answerState = answerState,
                        mathCorrect = mathCorrect,
                        isScrolledToBottom = isScrolledToBottom,
                        canProceed = canProceed,
                        buttonScale = buttonScale,
                        onAgree = onAgree,
                        onContentHeightChanged = {},
                    )
                },
            ) { innerPadding ->
                AgreementDocument(
                    showContent = showContent,
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(scrollState),
                    contentPadding = innerPadding,
                    topPadding = 16.dp,
                    bottomPadding = 24.dp,
                    spacing = 16.dp,
                    largeTitle = { AdaptiveGlasmioLargeTitle() },
                )
            }
        },
    )
}
