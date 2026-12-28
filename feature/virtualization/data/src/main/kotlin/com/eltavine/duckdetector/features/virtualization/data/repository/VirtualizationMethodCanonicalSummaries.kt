/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.eltavine.duckdetector.features.virtualization.data.repository

import com.eltavine.duckdetector.capability.helperprocess.data.SacrificialSyscallPackResult
import com.eltavine.duckdetector.capability.helperprocess.data.VirtualizationTrapResult
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationMethodOutcome
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignal
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalSeverity

internal fun methodSummary(signals: List<VirtualizationSignal>): String = when {
    signals.any { it.severity == VirtualizationSignalSeverity.DANGER } -> "${signals.size} hit(s)"
    signals.any { it.severity == VirtualizationSignalSeverity.WARNING } -> "${signals.size} hit(s)"
    signals.any { it.severity == VirtualizationSignalSeverity.INFO } -> "${signals.size} info hit(s)"
    else -> "Clean"
}

internal fun methodOutcome(signals: List<VirtualizationSignal>): VirtualizationMethodOutcome = when {
    signals.any { it.severity == VirtualizationSignalSeverity.DANGER } -> VirtualizationMethodOutcome.DANGER
    signals.any { it.severity == VirtualizationSignalSeverity.WARNING } -> VirtualizationMethodOutcome.WARNING
    signals.any { it.severity == VirtualizationSignalSeverity.INFO } -> VirtualizationMethodOutcome.INFO
    else -> VirtualizationMethodOutcome.CLEAN
}

internal fun honeypotSummary(results: List<VirtualizationTrapResult>): String {
    val supported = results.filter { it.supported }
    return when {
        supported.isEmpty() -> "Unsupported"
        supported.any { it.suspicious } -> "${supported.count { it.suspicious }} suspicious trap(s)"
        supported.all { it.clean } -> "Clean"
        else -> "Partial"
    }
}

internal fun honeypotOutcome(results: List<VirtualizationTrapResult>): VirtualizationMethodOutcome {
    val supported = results.filter { it.supported }
    return when {
        supported.isEmpty() -> VirtualizationMethodOutcome.SUPPORT
        supported.any { it.suspicious } -> VirtualizationMethodOutcome.WARNING
        supported.all { it.clean } -> VirtualizationMethodOutcome.CLEAN
        else -> VirtualizationMethodOutcome.SUPPORT
    }
}

internal fun syscallPackSummary(result: SacrificialSyscallPackResult): String = when {
    !result.supported -> "Unsupported"
    result.suspiciousItems.isNotEmpty() -> "${result.suspiciousItems.size} suspicious syscall(s)"
    result.items.isNotEmpty() && result.items.all { it.clean } -> "Clean"
    else -> "Partial"
}

internal fun syscallPackOutcome(result: SacrificialSyscallPackResult): VirtualizationMethodOutcome = when {
    !result.supported -> VirtualizationMethodOutcome.SUPPORT
    result.suspiciousItems.isNotEmpty() -> VirtualizationMethodOutcome.WARNING
    result.items.isNotEmpty() && result.items.all { it.clean } -> VirtualizationMethodOutcome.CLEAN
    else -> VirtualizationMethodOutcome.SUPPORT
}
