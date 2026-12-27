/*
 * Copyright 2026 Duck Apps Contributor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.eltavine.duckdetector.core.designsystem.theme

import androidx.compose.runtime.Immutable
import androidx.compose.runtime.ProvidableCompositionLocal
import androidx.compose.runtime.staticCompositionLocalOf

/** Shared UI-only state for the optional Fluent cool-Mica surface tint toggle. */
@Immutable
public data class FluentCoolMicaState(
    public val enabled: Boolean = false,
    public val onEnabledChange: (Boolean) -> Unit = {},
)

public val LocalFluentCoolMicaState: ProvidableCompositionLocal<FluentCoolMicaState> =
    staticCompositionLocalOf { FluentCoolMicaState() }
