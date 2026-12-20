package com.eltavine.duckdetector.core.designsystem.theme

import android.os.Build
import io.github.xiaotong6666.uihelper.mode.UiMode

/** Duck owns the preference order, not the component mode. */
public fun availableDuckStyles(sdk: Int = Build.VERSION.SDK_INT): List<UiMode> =
    listOf(UiMode.Glasmio, UiMode.Fluent, UiMode.Material, UiMode.Miuix).filter { it.isSupported(sdk) }

public fun resolveDuckStyle(value: String?, sdk: Int = Build.VERSION.SDK_INT): UiMode =
    availableDuckStyles(sdk).firstOrNull { it.value == value }
        ?: UiMode.Glasmio.supportedOrFallback(sdk)

public val UiMode.duckStyleLabel: String
    get() = when (this) {
        UiMode.Glasmio -> "Glasmio"
        UiMode.Material -> "Material"
        UiMode.Miuix -> "MIUIX"
        UiMode.Fluent -> "Fluent"
    }
