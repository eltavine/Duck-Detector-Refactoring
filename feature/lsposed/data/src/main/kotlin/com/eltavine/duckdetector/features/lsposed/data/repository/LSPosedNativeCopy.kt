/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.eltavine.duckdetector.features.lsposed.data.repository

import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedRuntimeCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedText
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText

/**
 * Native traces arrive as label strings from the probe bridge. Known probe labels map to typed
 * copy; an unrecognised future label stays a literal so new native evidence is never hidden.
 */
internal fun nativeTraceLabelCopy(label: String): LSPosedText = when (label) {
    "LSPosed runtime mapping" -> lsposedText(LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LSPOSED)
    "LSPosed package mapping" -> lsposedText(LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_ORG_LSPOSED)
    "libXposed runtime mapping" -> lsposedText(LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LIBXPOSED)
    "XposedBridge runtime mapping" -> lsposedText(LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_XPOSEDBRIDGE)
    "Xposed API runtime mapping" -> lsposedText(LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_XPOSED_API)
    "LSPlant runtime mapping" -> lsposedText(LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LSPLANT)
    "LSPosed dex mapping" -> lsposedText(LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LSPD_DEX)
    "LSPosed native mapping" -> lsposedText(LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LSPD_SO)
    "LSPosed bridge mapping" -> lsposedText(LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LIBLSPD)
    "EdXposed runtime mapping" -> lsposedText(LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_EDXPOSED)
    "EdXposed native mapping" -> lsposedText(LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LIBEDXP)
    "LSPatch runtime mapping" -> lsposedText(LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LSPATCH)
    "Heap residual" -> lsposedText(LSPosedRuntimeCopyKey.RT_NATIVE_HEAP_RESIDUAL)
    "Above-baseline ART ClassLoader count" ->
        lsposedText(LSPosedRuntimeCopyKey.RT_NATIVE_ART_ABOVE_BASELINE)
    else -> lsposedLiteral(label)
}
