package com.eltavine.duckdetector.core.designsystem.theme

import android.os.Build
import androidx.compose.runtime.ProvidableCompositionLocal
import androidx.compose.runtime.staticCompositionLocalOf

/** Persist names independently of uihelper's two rendering modes. */
public enum class DuckStyle(public val value: String, public val label: String) {
    Glasmio("glasmio", "Glasmio"),
    Material("material", "Material 3"),
    Miuix("miuix", "MIUIX"),
    ;

    public companion object {
        public fun available(sdk: Int = Build.VERSION.SDK_INT): List<DuckStyle> =
            if (sdk >= Build.VERSION_CODES.S) entries else listOf(Material, Miuix)

        public fun resolve(value: String?, sdk: Int = Build.VERSION.SDK_INT): DuckStyle {
            val supported = available(sdk)
            return supported.firstOrNull { it.value == value } ?: supported.first()
        }
    }
}

public val LocalDuckStyle: ProvidableCompositionLocal<DuckStyle> = staticCompositionLocalOf { DuckStyle.Material }
