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

package com.eltavine.duckdetector.core.ui.components

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import com.eltavine.duckdetector.core.ui.LocalAppBuildInfo
import com.eltavine.duckdetector.core.ui.R
import io.github.xiaotong6666.uihelper.adaptive.adaptiveValue
import io.github.xiaotong6666.uihelper.common.CornerRibbon
import top.yukonga.miuix.kmp.theme.MiuixTheme

/** A ribbon across the top end corner that marks every screen of an alpha build. */
@Composable
public fun AlphaBuildBanner(
    modifier: Modifier = Modifier,
    isAlphaBuild: Boolean = LocalAppBuildInfo.current.isAlphaVersion,
) {
    if (!isAlphaBuild) {
        return
    }

    val isDarkTheme = isSystemInDarkTheme()
    val bannerColor = adaptiveValue(
        material = if (isDarkTheme) Color(0xFFFFB74D) else Color(0xFFD84315),
        miuix = MiuixTheme.colorScheme.primary,
        glasmio = MaterialTheme.colorScheme.primary,
        fluent = MaterialTheme.colorScheme.primary,
    )
    val textColor = adaptiveValue(
        material = if (isDarkTheme) Color.Black else Color.White,
        miuix = MiuixTheme.colorScheme.onPrimary,
        glasmio = MaterialTheme.colorScheme.onPrimary,
        fluent = MaterialTheme.colorScheme.onPrimary,
    )

    CornerRibbon(
        label = stringResource(R.string.alpha_banner),
        bannerColor = bannerColor,
        textColor = textColor,
        modifier = modifier,
    )
}
