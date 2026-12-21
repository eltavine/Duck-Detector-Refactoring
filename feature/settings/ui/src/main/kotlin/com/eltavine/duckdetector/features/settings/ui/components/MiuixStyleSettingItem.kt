package com.eltavine.duckdetector.features.settings.ui.components

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DisplaySettings
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.res.stringResource
import com.eltavine.duckdetector.core.designsystem.theme.DuckMiuixStyle
import com.eltavine.duckdetector.core.designsystem.theme.availableDuckStyles
import com.eltavine.duckdetector.core.designsystem.theme.duckStyleLabel
import com.eltavine.duckdetector.features.settings.ui.R
import io.github.xiaotong6666.uihelper.miuix.primitive.MiuixCascadingSettingsItem
import io.github.xiaotong6666.uihelper.miuix.primitive.MiuixCascadingSettingsOption
import io.github.xiaotong6666.uihelper.mode.UiMode

@Composable
internal fun MiuixStyleSettingItem(
    selectedStyle: DuckMiuixStyle,
    onUiModeChange: (UiMode) -> Unit,
    onMiuixStyleChange: (DuckMiuixStyle) -> Unit,
) {
    val os3 = stringResource(R.string.settings_ui_style_miuix_os3)
    val os4 = stringResource(R.string.settings_ui_style_miuix_os4)
    val activeVariant = stringResource(
        when (selectedStyle) {
            DuckMiuixStyle.Os3 -> R.string.settings_ui_style_miuix_os3_short
            DuckMiuixStyle.Os4 -> R.string.settings_ui_style_miuix_os4_short
        },
    )
    val currentOnUiModeChange by rememberUpdatedState(onUiModeChange)
    val currentOnMiuixStyleChange by rememberUpdatedState(onMiuixStyleChange)
    val options = remember(selectedStyle, os3, os4) {
        availableDuckStyles().map { mode ->
            if (mode == UiMode.Miuix) {
                MiuixCascadingSettingsOption(
                    label = mode.duckStyleLabel,
                    selected = true,
                    children = listOf(
                        MiuixCascadingSettingsOption(
                            label = os3,
                            selected = selectedStyle == DuckMiuixStyle.Os3,
                            onClick = { currentOnMiuixStyleChange(DuckMiuixStyle.Os3) },
                        ),
                        MiuixCascadingSettingsOption(
                            label = os4,
                            selected = selectedStyle == DuckMiuixStyle.Os4,
                            onClick = { currentOnMiuixStyleChange(DuckMiuixStyle.Os4) },
                        ),
                    ),
                )
            } else {
                MiuixCascadingSettingsOption(
                    label = mode.duckStyleLabel,
                    onClick = { currentOnUiModeChange(mode) },
                )
            }
        }
    }
    MiuixCascadingSettingsItem(
        title = stringResource(R.string.settings_ui_style_title),
        description = stringResource(R.string.settings_ui_style_description),
        valueLabel = stringResource(R.string.settings_ui_style_miuix_value, UiMode.Miuix.duckStyleLabel, activeVariant),
        options = options,
        icon = Icons.Rounded.DisplaySettings,
    )
}
