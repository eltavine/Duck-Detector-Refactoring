/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.features.lsposed.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedClassLoaderKind
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapClassification
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapConfidence
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethod
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageVisibility
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey.*
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedText
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderMetricKind
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedHeaderFact

internal fun LSPosedHeaderFact.copyLabel(): UiText = lsposedText(
    when (this) {
        LSPosedHeaderFact.CRITICAL -> FACT_CRITICAL
        LSPosedHeaderFact.REVIEW -> FACT_REVIEW
        LSPosedHeaderFact.BRIDGE -> FACT_BRIDGE
        LSPosedHeaderFact.PACKAGES -> FACT_PACKAGES
    },
)

internal fun LSPosedMethod.copyLabel(): UiText = lsposedText(
    when (this) {
        LSPosedMethod.CLASS_LOAD -> ML_CLASS_LOAD
        LSPosedMethod.CLASS_LOADER_CHAIN -> ML_CLASS_LOADER_CHAIN
        LSPosedMethod.XPOSED_BRIDGE_FIELDS -> ML_XPOSED_BRIDGE_FIELDS
        LSPosedMethod.PACKAGE_CATALOG -> ML_PACKAGE_CATALOG
        LSPosedMethod.XPOSED_META_DATA -> ML_XPOSED_META_DATA
        LSPosedMethod.STACK_TRACE -> ML_STACK_TRACE
        LSPosedMethod.HOOK_CALLBACKS -> ML_HOOK_CALLBACKS
        LSPosedMethod.BINDER_BRIDGE -> ML_BINDER_BRIDGE
        LSPosedMethod.SYSTEM_SERVER_OUTPUT -> ML_SYSTEM_SERVER_OUTPUT
        LSPosedMethod.BINDER_TIMING -> ML_BINDER_TIMING
        LSPosedMethod.ZYGOTE_PERMISSIONS -> ML_ZYGOTE_PERMISSIONS
        LSPosedMethod.RUNTIME_ARTIFACTS -> ML_RUNTIME_ARTIFACTS
        LSPosedMethod.LOGCAT_LEAKS -> ML_LOGCAT_LEAKS
        LSPosedMethod.DIRTY_SEPOLICY -> ML_DIRTY_SEPOLICY
        LSPosedMethod.STARTUP_IO -> ML_STARTUP_IO
        LSPosedMethod.NATIVE_MAPS -> ML_NATIVE_MAPS
        LSPosedMethod.NATIVE_HEAP -> ML_NATIVE_HEAP
        LSPosedMethod.NATIVE_LIBRARY -> ML_NATIVE_LIBRARY
        LSPosedMethod.ART_CLASSLOADERS -> ML_ART_CLASSLOADERS
        LSPosedMethod.PACKAGE_MANAGER_PROBE -> ML_PACKAGE_MANAGER
        LSPosedMethod.SIGNAL_SUMMARY -> ML_SIGNAL_SUMMARY
    },
)

internal fun LSPosedClassLoaderMetricKind.copyLabel(): UiText = lsposedText(
    when (this) {
        LSPosedClassLoaderMetricKind.ART_CLASSLINKER -> METRIC_ART_CLASSLINKER
        LSPosedClassLoaderMetricKind.JVM_REACHABLE -> METRIC_JVM_REACHABLE
        LSPosedClassLoaderMetricKind.CENSUS_GAP -> METRIC_CENSUS_GAP
    },
)

internal fun LSPosedClassLoaderKind.copyLabel(): UiText = lsposedText(
    when (this) {
        LSPosedClassLoaderKind.BOOT_OR_SYSTEM -> SC_KIND_BOOT_OR_SYSTEM
        LSPosedClassLoaderKind.APP_OR_CONTEXT -> SC_KIND_APP_OR_CONTEXT
        LSPosedClassLoaderKind.IN_MEMORY_OR_CUSTOM -> SC_KIND_IN_MEMORY_OR_CUSTOM
        LSPosedClassLoaderKind.INJECTED_FRAMEWORK -> SC_KIND_INJECTED_FRAMEWORK
    },
)

internal fun LSPosedPackageVisibility.copyLabel(): UiText = lsposedText(
    when (this) {
        LSPosedPackageVisibility.FULL -> VALUE_FULL
        LSPosedPackageVisibility.RESTRICTED -> VALUE_RESTRICTED
        LSPosedPackageVisibility.UNKNOWN -> VALUE_UNKNOWN
    },
)

internal fun LSPosedHeapClassification.copyLabel(): UiText = lsposedText(
    when (this) {
        LSPosedHeapClassification.UNAVAILABLE -> SC_HEAP_UNAVAILABLE
        LSPosedHeapClassification.NO_EARLY_RESIDUE -> SC_HEAP_NO_EARLY
        LSPosedHeapClassification.LIMITED_COVERAGE -> SC_HEAP_LIMITED
        LSPosedHeapClassification.EARLY_ONLY_RESIDUE -> SC_HEAP_EARLY_ONLY
        LSPosedHeapClassification.EARLY_RESIDUE_RUNTIME_UNAVAILABLE ->
            SC_HEAP_EARLY_RUNTIME_UNAVAILABLE
        LSPosedHeapClassification.POSSIBLE_INHERITED_RESIDUE -> SC_HEAP_POSSIBLE_INHERITED
        LSPosedHeapClassification.MIXED_RESIDUE -> SC_HEAP_MIXED
        LSPosedHeapClassification.RUNTIME_ONLY_RESIDUE -> SC_HEAP_RUNTIME_ONLY
        LSPosedHeapClassification.UNATTRIBUTED_RESIDUE -> SC_HEAP_UNATTRIBUTED
        LSPosedHeapClassification.CORROBORATED_EARLY -> SC_HEAP_CORROBORATED_EARLY
        LSPosedHeapClassification.CORROBORATED_RUNTIME -> SC_HEAP_CORROBORATED_RUNTIME
    },
)

internal fun LSPosedHeapConfidence.copyLabel(): UiText = lsposedText(
    when (this) {
        LSPosedHeapConfidence.LIMITED -> SC_HEAP_CONF_LIMITED
        LSPosedHeapConfidence.TEMPORAL -> SC_HEAP_CONF_TEMPORAL
        LSPosedHeapConfidence.INDEPENDENT -> SC_HEAP_CONF_INDEPENDENT
    },
)
