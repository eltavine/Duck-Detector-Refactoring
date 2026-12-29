/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.eltavine.duckdetector.features.virtualization.data.repository

import com.eltavine.duckdetector.capability.helperprocess.data.SacrificialSyscallPackResult
import com.eltavine.duckdetector.capability.helperprocess.data.VirtualizationTrapResult
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyText
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignal
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalSeverity
import com.eltavine.duckdetector.features.virtualization.domain.countArg
import com.eltavine.duckdetector.features.virtualization.domain.message
import com.eltavine.duckdetector.features.virtualization.domain.plural

internal fun methodSummaryCopy(signals: List<VirtualizationSignal>): VirtualizationCopyText {
    return when {
        signals.any {
            it.severity == VirtualizationSignalSeverity.DANGER ||
                it.severity == VirtualizationSignalSeverity.WARNING
        } -> plural(
            VirtualizationCopyId.METHOD_SUMMARY_HITS,
            signals.size,
            countArg(signals.size),
        )
        signals.any { it.severity == VirtualizationSignalSeverity.INFO } -> plural(
            VirtualizationCopyId.METHOD_SUMMARY_INFO_HITS,
            signals.size,
            countArg(signals.size),
        )
        else -> message(VirtualizationCopyId.VALUE_CLEAN)
    }
}

internal fun honeypotSummaryCopy(results: List<VirtualizationTrapResult>): VirtualizationCopyText {
    val supported = results.filter { it.supported }
    return when {
        supported.isEmpty() -> message(VirtualizationCopyId.VALUE_UNSUPPORTED)
        supported.any { it.suspicious } -> {
            val count = supported.count { it.suspicious }
            plural(
                VirtualizationCopyId.METHOD_SUMMARY_SUSPICIOUS_TRAPS,
                count,
                countArg(count),
            )
        }
        supported.all { it.clean } -> message(VirtualizationCopyId.VALUE_CLEAN)
        else -> message(VirtualizationCopyId.VALUE_PARTIAL)
    }
}

internal fun syscallPackSummaryCopy(result: SacrificialSyscallPackResult): VirtualizationCopyText {
    return when {
        !result.supported -> message(VirtualizationCopyId.VALUE_UNSUPPORTED)
        result.suspiciousItems.isNotEmpty() -> {
            val count = result.suspiciousItems.size
            plural(
                VirtualizationCopyId.METHOD_SUMMARY_SUSPICIOUS_SYSCALLS,
                count,
                countArg(count),
            )
        }
        result.items.isNotEmpty() && result.items.all { it.clean } ->
            message(VirtualizationCopyId.VALUE_CLEAN)
        else -> message(VirtualizationCopyId.VALUE_PARTIAL)
    }
}
