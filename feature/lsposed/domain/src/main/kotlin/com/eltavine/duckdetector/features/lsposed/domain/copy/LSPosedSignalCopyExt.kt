/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.eltavine.duckdetector.features.lsposed.domain.copy

import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal

fun LSPosedSignal.localized(
    label: LSPosedText,
    value: LSPosedText = lsposedLiteral(this.value),
    detail: LSPosedText = lsposedLiteral(this.detail),
): LSPosedSignal = copy(copy = LSPosedSignalCopy(label = label, value = value, detail = detail))

fun LSPosedSignal.localized(
    labelKey: LSPosedCopyKey,
    vararg labelArgs: LSPosedText,
    value: LSPosedText = lsposedLiteral(this.value),
    detail: LSPosedText = lsposedLiteral(this.detail),
): LSPosedSignal = localized(
    label = lsposedText(labelKey, *labelArgs),
    value = value,
    detail = detail,
)
