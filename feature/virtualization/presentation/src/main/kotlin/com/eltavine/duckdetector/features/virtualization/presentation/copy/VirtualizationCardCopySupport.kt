/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.eltavine.duckdetector.features.virtualization.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText

internal fun virtualizationText(key: VirtualizationCopyKey, vararg args: TextArg): UiText =
    UiText.Message(key, args.toList())

internal fun virtualizationPlural(
    key: VirtualizationCopyKey,
    count: Int,
    vararg args: TextArg,
): UiText = UiText.Plural(key, count.toLong(), args.toList())

internal fun virtualizationCount(value: Int): TextArg = TextArg.Count(value.toLong())

internal fun virtualizationRaw(value: String): TextArg = TextArg.Literal(value)

internal fun virtualizationNested(value: UiText): TextArg = TextArg.Nested(value)

internal fun virtualizationCountText(value: Int): UiText =
    virtualizationText(VirtualizationCopyKey.VALUE_COUNT, virtualizationCount(value))
