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

package com.eltavine.duckdetector.core.designsystem.theme

import android.app.Activity
import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialExpressiveTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MotionScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat
import com.materialkolor.PaletteStyle
import com.materialkolor.dynamiccolor.ColorSpec
import com.materialkolor.material3.rememberDynamicColorScheme
import io.github.xiaotong6666.uihelper.mode.AdaptiveInteractionRuntime
import io.github.xiaotong6666.uihelper.mode.AdaptiveTheme
import io.github.xiaotong6666.uihelper.mode.FluentConfig
import io.github.xiaotong6666.uihelper.mode.GlasmioConfig
import io.github.xiaotong6666.uihelper.mode.LocalMiuixVisualStyle
import io.github.xiaotong6666.uihelper.mode.MiuixConfig
import io.github.xiaotong6666.uihelper.mode.MiuixVisualStyle
import io.github.xiaotong6666.uihelper.mode.materialCompatibilityColorSchemeFromMiuix
import io.github.xiaotong6666.uihelper.mode.UiMode

/** Keep the same content subtree while switching styles so scans are not recreated. */
@Composable
public fun DuckDetectorTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    uiMode: UiMode = resolveDuckStyle(null),
    content: @Composable () -> Unit,
) {
    val baseScheme = if (darkTheme) DarkMonochromeScheme else LightMonochromeScheme
    val view = LocalView.current
    val context = LocalContext.current

    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as Activity).window
            WindowCompat.setDecorFitsSystemWindows(window, false)
            WindowCompat.getInsetsController(window, view).isAppearanceLightStatusBars = !darkTheme
            WindowCompat.getInsetsController(window, view).isAppearanceLightNavigationBars =
                !darkTheme
        }
    }

    val style = resolveDuckStyle(uiMode.value)
    val appMaterialScheme = if (style == UiMode.Material) {
        val seed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            if (darkTheme) {
                dynamicDarkColorScheme(context).primary
            } else {
                dynamicLightColorScheme(context).primary
            }
        } else {
            baseScheme.primary
        }
        rememberDynamicColorScheme(
            seedColor = seed,
            isDark = darkTheme,
            style = PaletteStyle.TonalSpot,
            specVersion = ColorSpec.SpecVersion.SPEC_2025,
        )
    } else null
    val appGlassScheme = if (style == UiMode.Glasmio) remember(darkTheme) { glassScheme(darkTheme) } else null
    val appGlassTypography = if (style == UiMode.Glasmio) remember { glassTypography() } else null
    val fluentAccent = Color.Unspecified
    val fluentCoolMica = LocalFluentCoolMicaState.current.enabled
    AdaptiveTheme(
        uiMode = style,
        darkTheme = darkTheme,
        materialColorScheme = appMaterialScheme ?: appGlassScheme,
        glassTypography = appGlassTypography,
        glasmioConfig = GlasmioConfig(switchOnTintColor = appGlassScheme?.primary ?: Color.Unspecified),
        miuixConfig = MiuixConfig(
            blurEnabled = style == UiMode.Miuix && LocalMiuixVisualStyle.current == MiuixVisualStyle.Os3,
        ),
        fluentConfig = FluentConfig(
            accentColor = fluentAccent,
            coolMicaSurface = fluentCoolMica,
        ),
    ) {
        val colorScheme = when (style) {
            UiMode.Glasmio -> requireNotNull(appGlassScheme)
            UiMode.Miuix -> materialCompatibilityColorSchemeFromMiuix(baseScheme)
            UiMode.Material -> requireNotNull(appMaterialScheme)
            UiMode.Fluent -> MaterialTheme.colorScheme
        }
        val palette = if (style == UiMode.Fluent) {
            fluentPalette(colorScheme)
        } else {
            remember(colorScheme, darkTheme, style) {
                when (style) {
                    UiMode.Glasmio -> glassPalette(colorScheme, darkTheme)
                    UiMode.Miuix -> duckPalette(colorScheme, darkTheme)
                    UiMode.Material -> expressiveDuckPalette(colorScheme, darkTheme)
                    UiMode.Fluent -> error("Fluent palette is read from the installed theme")
                }
            }
        }

        if (style == UiMode.Glasmio || style == UiMode.Fluent) {
            AdaptiveInteractionRuntime {
                CompositionLocalProvider(LocalDuckPalette provides palette) { content() }
            }
            return@AdaptiveTheme
        }

        MaterialExpressiveTheme(
            colorScheme = colorScheme,
            typography = when (style) {
                UiMode.Glasmio, UiMode.Fluent -> error("Glasmio/Fluent theme is installed by AdaptiveTheme")
                UiMode.Material -> ExpressiveTypography
                UiMode.Miuix -> Typography
            },
            shapes = when (style) {
                UiMode.Glasmio, UiMode.Fluent -> error("Glasmio/Fluent theme is installed by AdaptiveTheme")
                UiMode.Material -> ExpressiveShapes
                UiMode.Miuix -> Shapes
            },
            motionScheme = if (style == UiMode.Material) MotionScheme.expressive() else MotionScheme.standard(),
        ) {
            AdaptiveInteractionRuntime {
                CompositionLocalProvider(LocalDuckPalette provides palette) { content() }
            }
        }
    }
}
