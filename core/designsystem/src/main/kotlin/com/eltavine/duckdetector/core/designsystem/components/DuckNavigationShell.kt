package com.eltavine.duckdetector.core.designsystem.components

import androidx.compose.animation.Crossfade
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.theme.DuckStyle
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.designsystem.theme.GlassContent
import com.eltavine.duckdetector.core.designsystem.theme.LocalDuckStyle
import io.github.neoruaa.glasmio.glass.GlasmioBackdropHost
import io.github.neoruaa.glasmio.icons.SfSymbol
import io.github.neoruaa.glasmio.ui.GlasmioNavigationBar
import io.github.neoruaa.glasmio.ui.GlasmioTabItem
import io.github.neoruaa.glasmio.ui.GlasmioTopBar
import io.github.neoruaa.glasmio.ui.GlasmioTopBarStyle
import io.github.neoruaa.glasmio.ui.NavigationBarSurfaceHeight
import io.github.xiaotong6666.uihelper.chrome.AdaptiveNavigationShell
import io.github.xiaotong6666.uihelper.chrome.NavigationShellItem

@Composable
public fun DuckNavigationShell(
    items: List<NavigationShellItem>,
    selectedIndex: Int,
    onSelectedIndexChange: (Int) -> Unit,
    content: @Composable (Int, PaddingValues, Modifier) -> Unit,
) {
    if (LocalDuckStyle.current != DuckStyle.Glasmio) {
        AdaptiveNavigationShell(items, selectedIndex, onSelectedIndexChange) { page, padding, _, modifier ->
            content(page, padding, modifier)
        }
        return
    }
    GlassContent {
        val pages = rememberSaveableStateHolder()
        val safe = WindowInsets.safeDrawing.asPaddingValues()
        val background = DuckTheme.palette.groupedBackground
        val selected = items[selectedIndex]
        GlasmioBackdropHost(
            modifier = Modifier.fillMaxSize().background(background)
                .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal)),
            sampledContent = {
                Crossfade(selectedIndex, label = "Root tabs") { page ->
                    pages.SaveableStateProvider(page) {
                        content(
                            page,
                            PaddingValues(
                                top = safe.calculateTopPadding() + 54.dp,
                                bottom = safe.calculateBottomPadding() + NavigationBarSurfaceHeight + 12.dp,
                            ),
                            Modifier,
                        )
                    }
                }
            },
            overlayContent = {
                GlasmioTopBar(
                    title = selected.topBarTitle,
                    style = GlasmioTopBarStyle.CompactLargeTitle,
                    actions = selected.trailingContent ?: {},
                    modifier = Modifier.fillMaxWidth().background(
                        Brush.verticalGradient(0f to background, 0.72f to background.copy(alpha = .96f), 1f to background.copy(alpha = 0f)),
                    ).padding(top = safe.calculateTopPadding(), bottom = 12.dp),
                )
                GlasmioNavigationBar(
                    items = listOf(
                        GlasmioTabItem(0, items[0].title, if (selectedIndex == 0) SfSymbol.HouseFilled else SfSymbol.House),
                        GlasmioTabItem(1, items[1].title, SfSymbol.Gearshape),
                    ),
                    selectedKey = selectedIndex,
                    onSelected = onSelectedIndexChange,
                    onExpand = {},
                    compactProgress = remember { mutableFloatStateOf(0f) },
                    compactSize = 48.dp,
                    modifier = Modifier.align(Alignment.BottomCenter)
                        .padding(bottom = safe.calculateBottomPadding() + 8.dp)
                        .widthIn(max = 260.dp).fillMaxWidth(),
                )
            },
        )
    }
}
