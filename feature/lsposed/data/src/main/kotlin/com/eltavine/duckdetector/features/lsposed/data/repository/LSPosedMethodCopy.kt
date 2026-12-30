/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.features.lsposed.data.repository

import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedText
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethod
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodResult
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedMethodCopy
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText

internal fun LSPosedMethod.labelCopy(): LSPosedText = lsposedText(
    when (this) {
        LSPosedMethod.CLASS_LOAD -> LSPosedCopyKey.ML_CLASS_LOAD
        LSPosedMethod.CLASS_LOADER_CHAIN -> LSPosedCopyKey.ML_CLASS_LOADER_CHAIN
        LSPosedMethod.XPOSED_BRIDGE_FIELDS -> LSPosedCopyKey.ML_XPOSED_BRIDGE_FIELDS
        LSPosedMethod.PACKAGE_CATALOG -> LSPosedCopyKey.ML_PACKAGE_CATALOG
        LSPosedMethod.XPOSED_META_DATA -> LSPosedCopyKey.ML_XPOSED_META_DATA
        LSPosedMethod.STACK_TRACE -> LSPosedCopyKey.ML_STACK_TRACE
        LSPosedMethod.HOOK_CALLBACKS -> LSPosedCopyKey.ML_HOOK_CALLBACKS
        LSPosedMethod.BINDER_BRIDGE -> LSPosedCopyKey.ML_BINDER_BRIDGE
        LSPosedMethod.SYSTEM_SERVER_OUTPUT -> LSPosedCopyKey.ML_SYSTEM_SERVER_OUTPUT
        LSPosedMethod.BINDER_TIMING -> LSPosedCopyKey.ML_BINDER_TIMING
        LSPosedMethod.ZYGOTE_PERMISSIONS -> LSPosedCopyKey.ML_ZYGOTE_PERMISSIONS
        LSPosedMethod.RUNTIME_ARTIFACTS -> LSPosedCopyKey.ML_RUNTIME_ARTIFACTS
        LSPosedMethod.LOGCAT_LEAKS -> LSPosedCopyKey.ML_LOGCAT_LEAKS
        LSPosedMethod.DIRTY_SEPOLICY -> LSPosedCopyKey.ML_DIRTY_SEPOLICY
        LSPosedMethod.STARTUP_IO -> LSPosedCopyKey.ML_STARTUP_IO
        LSPosedMethod.NATIVE_MAPS -> LSPosedCopyKey.ML_NATIVE_MAPS
        LSPosedMethod.NATIVE_HEAP -> LSPosedCopyKey.ML_NATIVE_HEAP
        LSPosedMethod.NATIVE_LIBRARY -> LSPosedCopyKey.ML_NATIVE_LIBRARY
        LSPosedMethod.ART_CLASSLOADERS -> LSPosedCopyKey.ML_ART_CLASSLOADERS
        LSPosedMethod.PACKAGE_MANAGER_PROBE -> LSPosedCopyKey.ML_PACKAGE_MANAGER
        LSPosedMethod.SIGNAL_SUMMARY -> LSPosedCopyKey.ML_SIGNAL_SUMMARY
    },
)

internal fun LSPosedMethod.result(
    summary: String,
    summaryCopy: LSPosedText,
    outcome: LSPosedMethodOutcome,
    detail: String,
    detailCopy: LSPosedText = lsposedLiteral(detail),
): LSPosedMethodResult = LSPosedMethodResult(
    method = this,
    summary = summary,
    outcome = outcome,
    detail = detail,
    copy = LSPosedMethodCopy(
        label = labelCopy(),
        summary = summaryCopy,
        detail = detailCopy,
    ),
)

internal fun LSPosedMethodResult.withCopy(
    summaryCopy: LSPosedText,
    detailCopy: LSPosedText = lsposedLiteral(detail),
): LSPosedMethodResult = copy(copy = LSPosedMethodCopy(method.labelCopy(), summaryCopy, detailCopy))
