/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.ui.shell

import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.Update
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.ui.components.DuckIcon
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveHeroGlyph
import io.github.xiaotong6666.uihelper.adaptive.adaptiveContainerContentColor
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode
import top.yukonga.miuix.kmp.theme.MiuixTheme

/** Shared leading icon for standalone configuration cards. */
@Composable
internal fun StartupPolicyIcon(icon: ImageVector) {
    when (LocalUiMode.current) {
        UiMode.Material -> AdaptiveHeroGlyph(
            icon = icon,
            surfaceColor = DuckTheme.palette.groupedInset,
            shape = MaterialTheme.shapes.medium,
            containerSize = 40.dp,
            iconSize = 22.dp,
        )
        UiMode.Glasmio -> AdaptiveHeroGlyph(
            icon = icon,
            // The native preference slot is 24 dp. Center the same disc there and in full-width cards.
            modifier = Modifier.requiredSize(36.dp),
            surfaceColor = MaterialTheme.colorScheme.primaryContainer,
            shape = CircleShape,
            containerSize = 36.dp,
            iconSize = 22.dp,
            tint = MaterialTheme.colorScheme.primary,
        )
        UiMode.Miuix -> DuckIcon(
            imageVector = icon,
            contentDescription = null,
            tint = MiuixTheme.colorScheme.onSurface,
            // Both update icons resolve to MIUIX Symbol.Update. Keep its inset ring at
            // the native 24 dp size, centered in the same 22 dp slot as the other rows.
            modifier = Modifier.padding(end = 12.dp).size(22.dp).then(
                if (icon == Icons.Rounded.SystemUpdate || icon == Icons.Rounded.Update) {
                    Modifier.requiredSize(24.dp)
                } else {
                    Modifier
                },
            ),
        )
        UiMode.Fluent -> DuckIcon(
            imageVector = icon,
            contentDescription = null,
            tint = adaptiveContainerContentColor(),
            modifier = Modifier.size(20.dp),
        )
    }
}
