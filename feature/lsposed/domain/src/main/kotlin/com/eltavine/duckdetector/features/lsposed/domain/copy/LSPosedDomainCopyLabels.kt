/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.eltavine.duckdetector.features.lsposed.domain.copy

import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapClassification

fun LSPosedHeapClassification.copyLabel(): LSPosedText = lsposedText(
    when (this) {
        LSPosedHeapClassification.UNAVAILABLE -> LSPosedCopyKey.SC_HEAP_UNAVAILABLE
        LSPosedHeapClassification.NO_EARLY_RESIDUE -> LSPosedCopyKey.SC_HEAP_NO_EARLY
        LSPosedHeapClassification.LIMITED_COVERAGE -> LSPosedCopyKey.SC_HEAP_LIMITED
        LSPosedHeapClassification.EARLY_ONLY_RESIDUE -> LSPosedCopyKey.SC_HEAP_EARLY_ONLY
        LSPosedHeapClassification.EARLY_RESIDUE_RUNTIME_UNAVAILABLE ->
            LSPosedCopyKey.SC_HEAP_EARLY_RUNTIME_UNAVAILABLE
        LSPosedHeapClassification.POSSIBLE_INHERITED_RESIDUE ->
            LSPosedCopyKey.SC_HEAP_POSSIBLE_INHERITED
        LSPosedHeapClassification.MIXED_RESIDUE -> LSPosedCopyKey.SC_HEAP_MIXED
        LSPosedHeapClassification.RUNTIME_ONLY_RESIDUE -> LSPosedCopyKey.SC_HEAP_RUNTIME_ONLY
        LSPosedHeapClassification.UNATTRIBUTED_RESIDUE -> LSPosedCopyKey.SC_HEAP_UNATTRIBUTED
        LSPosedHeapClassification.CORROBORATED_EARLY ->
            LSPosedCopyKey.SC_HEAP_CORROBORATED_EARLY
        LSPosedHeapClassification.CORROBORATED_RUNTIME ->
            LSPosedCopyKey.SC_HEAP_CORROBORATED_RUNTIME
    },
)
