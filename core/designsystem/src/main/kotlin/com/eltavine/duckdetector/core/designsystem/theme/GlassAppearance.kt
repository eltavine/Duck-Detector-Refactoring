package com.eltavine.duckdetector.core.designsystem.theme

import androidx.compose.material3.ColorScheme
import androidx.compose.ui.graphics.Color
import io.github.neoruaa.glasmio.core.GlasmioShapes
import io.github.neoruaa.glasmio.core.glasmioColorScheme
import io.github.neoruaa.glasmio.core.glasmioTypography

internal fun glassScheme(dark: Boolean): ColorScheme {
    val base = glasmioColorScheme(dark, if (dark) Color(0xFF409CFF) else Color(0xFF0066CC))
    val inset = if (dark) Color(0xFF2C2C2E) else Color(0xFFF2F2F7)
    val selection = if (dark) Color(0xFF102E4A) else Color(0xFFE5F1FF)
    return base.copy(
        surfaceContainerLowest = base.background, surfaceContainerLow = base.surface,
        surfaceContainer = base.surface, surfaceContainerHigh = inset, surfaceContainerHighest = inset,
        surfaceBright = base.surface, surfaceVariant = inset, surfaceTint = Color.Transparent,
        primaryContainer = selection, onPrimaryContainer = base.primary,
        secondary = base.primary, secondaryContainer = selection, onSecondaryContainer = base.primary,
    )
}

internal fun glassTypography() = glasmioTypography()

internal fun glassShapes() = GlasmioShapes().run { materialShapes().copy(medium = small, large = medium) }

internal fun glassPalette(scheme: ColorScheme, dark: Boolean) = DuckPalette(
    groupedBackground = scheme.background,
    groupedSurface = scheme.surface,
    groupedInset = scheme.surfaceContainerHigh,
    separator = scheme.outlineVariant,
    positive = if (dark) Color(0xFF30D158) else Color(0xFF178344),
    caution = if (dark) Color(0xFFFF9F0A) else Color(0xFFAE5700),
    critical = if (dark) Color(0xFFFF6961) else Color(0xFFC72C25),
    neutral = scheme.onSurfaceVariant,
)
