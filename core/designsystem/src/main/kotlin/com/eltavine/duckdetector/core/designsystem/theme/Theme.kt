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
import androidx.compose.material3.MotionScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat
import com.materialkolor.PaletteStyle
import com.materialkolor.dynamiccolor.ColorSpec
import com.materialkolor.rememberDynamicColorScheme
import io.github.xiaotong6666.uihelper.mode.AdaptiveInteractionRuntime
import io.github.xiaotong6666.uihelper.mode.AdaptiveTheme
import io.github.xiaotong6666.uihelper.mode.materialCompatibilityColorSchemeFromMiuix
import io.github.xiaotong6666.uihelper.mode.UiMode

/** Keep the same content subtree while switching styles so scans are not recreated. */
@Composable
public fun DuckDetectorTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    uiMode: DuckStyle = DuckStyle.resolve(null),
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

    val style = DuckStyle.resolve(uiMode.value)
    val appMaterialScheme = if (style == DuckStyle.Material) {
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
    val compatibilityMode = if (style == DuckStyle.Miuix) UiMode.Miuix else UiMode.Material
    AdaptiveTheme(uiMode = compatibilityMode, darkTheme = darkTheme, materialColorScheme = appMaterialScheme) {
        val colorScheme = when (style) {
            DuckStyle.Glasmio -> remember(darkTheme) { glassScheme(darkTheme) }
            DuckStyle.Miuix -> materialCompatibilityColorSchemeFromMiuix(baseScheme)
            DuckStyle.Material -> requireNotNull(appMaterialScheme)
        }
        val palette = remember(colorScheme, darkTheme, style) {
            when (style) {
                DuckStyle.Glasmio -> glassPalette(colorScheme, darkTheme)
                DuckStyle.Miuix -> duckPalette(colorScheme, darkTheme)
                DuckStyle.Material -> expressiveDuckPalette(colorScheme, darkTheme)
            }
        }

        MaterialExpressiveTheme(
            colorScheme = colorScheme,
            typography = when (style) {
                DuckStyle.Glasmio -> remember { glassTypography() }
                DuckStyle.Material -> ExpressiveTypography
                DuckStyle.Miuix -> Typography
            },
            shapes = when (style) {
                DuckStyle.Glasmio -> remember { glassShapes() }
                DuckStyle.Material -> ExpressiveShapes
                DuckStyle.Miuix -> Shapes
            },
            motionScheme = if (style == DuckStyle.Material) MotionScheme.expressive() else MotionScheme.standard(),
        ) {
            AdaptiveInteractionRuntime {
                CompositionLocalProvider(
                    LocalDuckStyle provides style,
                    LocalDuckPalette provides palette,
                    content = content,
                )
            }
        }
    }
}
