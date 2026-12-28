/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.eltavine.duckdetector.features.zygisk.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskFdTrapSignalMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskNativeTraceKind
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReport
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignal
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalGroup
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSemantic
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSeverity
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStage
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskDetailRowCopy
import com.eltavine.duckdetector.features.zygisk.presentation.rowIcon

internal class ZygiskSignalCopyMapper {
    private val startup = ZygiskStartupCopyMapper()

    fun map(report: ZygiskReport): List<ZygiskDetailRowCopy> = when (report.stage) {
        ZygiskStage.LOADING -> placeholders(text(ZygiskCopyKey.VALUE_PENDING), DetectorStatus.info(InfoKind.SUPPORT))
        ZygiskStage.FAILED -> placeholders(text(ZygiskCopyKey.VALUE_ERROR), DetectorStatus.info(InfoKind.ERROR))
        ZygiskStage.READY -> ready(report)
    }

    private fun ready(report: ZygiskReport): List<ZygiskDetailRowCopy> {
        val ptraceRows = ZygiskSystemPtraceCopyMapper().map(report.systemPtrace)
            .filter { it.status == DetectorStatus.danger() }
        if (report.signals.isNotEmpty() || ptraceRows.isNotEmpty()) {
            return ptraceRows + report.signals.map(::row)
        }
        val clean = report.fullyClean
        val provider = report.provider.hasEvidence && !clean
        val value = when {
            clean -> text(ZygiskCopyKey.VALUE_CLEAN)
            provider -> text(ZygiskCopyKey.SIGNAL_VALUE_CONFIGURATION_ONLY)
            report.startupIo?.limited == true -> text(ZygiskCopyKey.SIGNAL_VALUE_LIMITED_COVERAGE)
            else -> text(ZygiskCopyKey.VALUE_UNAVAILABLE)
        }
        val detail = when {
            clean -> text(ZygiskCopyKey.SIGNAL_CLEAN_DETAIL)
            provider -> text(ZygiskCopyKey.SIGNAL_CONFIG_ONLY_DETAIL)
            else -> coverage(report)
        }
        return listOf(
            ZygiskDetailRowCopy(
                label = text(ZygiskCopyKey.SIGNAL_SIGNALS_LABEL),
                value = value,
                status = if (clean) DetectorStatus.allClear() else DetectorStatus.info(InfoKind.SUPPORT),
                detail = listOf(detail),
                icon = null,
            ),
        )
    }

    private fun placeholders(value: UiText, status: DetectorStatus): List<ZygiskDetailRowCopy> =
        ZygiskSignalGroup.entries.map { group ->
            ZygiskDetailRowCopy(
                label = signalGroupLabel(group),
                value = value,
                status = status,
                icon = group.rowIcon(),
            )
        }

    private fun row(signal: ZygiskSignal): ZygiskDetailRowCopy = when (val semantic = signal.copySemantic) {
        ZygiskSignalSemantic.Raw -> ZygiskDetailRowCopy(
            label = literal(signal.label),
            value = literal(signal.value),
            status = signalStatus(signal.severity),
            detail = listOf(literal(signal.detail)),
            detailMonospace = signal.detailMonospace,
            icon = signal.group.rowIcon(),
        )
        is ZygiskSignalSemantic.FdTrap -> ZygiskDetailRowCopy(
            label = text(ZygiskCopyKey.SIGNAL_FD_TRAP_LABEL),
            value = fdValue(semantic.method),
            status = signalStatus(signal.severity),
            detail = listOf(fdTrapDetailText(semantic.detailKind, semantic.detailParameter, signal.detail)),
            detailMonospace = signal.detailMonospace,
            icon = signal.group.rowIcon(),
        )
        is ZygiskSignalSemantic.NativeTrace -> ZygiskDetailRowCopy(
            label = traceLabel(semantic.kind, signal.label),
            value = if (signal.severity == ZygiskSignalSeverity.DANGER) {
                text(ZygiskCopyKey.VALUE_DANGER)
            } else {
                text(ZygiskCopyKey.VALUE_REVIEW)
            },
            status = signalStatus(signal.severity),
            detail = listOf(literal(signal.detail)),
            detailMonospace = signal.detailMonospace,
            icon = signal.group.rowIcon(),
        )
        ZygiskSignalSemantic.SimdResidue -> ZygiskDetailRowCopy(
            label = text(ZygiskCopyKey.SIGNAL_SIMD_LABEL),
            value = text(ZygiskCopyKey.VALUE_REVIEW),
            status = signalStatus(signal.severity),
            detail = listOf(text(ZygiskCopyKey.SIGNAL_SIMD_DETAIL)),
            detailMonospace = signal.detailMonospace,
            icon = signal.group.rowIcon(),
        )
        is ZygiskSignalSemantic.StartupIo -> ZygiskDetailRowCopy(
            label = methodLabelText(ZygiskMethod.PROVIDER_STARTUP_IO),
            value = startup.summary(semantic.state, semantic.candidate),
            status = signalStatus(signal.severity),
            detail = listOf(text(ZygiskCopyKey.SIGNAL_STARTUP_DETAIL)),
            detailMonospace = signal.detailMonospace,
            icon = signal.group.rowIcon(),
        )
    }

    private fun fdValue(method: ZygiskFdTrapSignalMethod): UiText = text(
        when (method) {
            ZygiskFdTrapSignalMethod.EBADF -> ZygiskCopyKey.SIGNAL_FD_VALUE_EBADF
            ZygiskFdTrapSignalMethod.CORRUPTION -> ZygiskCopyKey.SIGNAL_FD_VALUE_CORRUPTION
            ZygiskFdTrapSignalMethod.PROCFS_ANOMALY -> ZygiskCopyKey.SIGNAL_FD_VALUE_PROCFS_ANOMALY
        },
    )

    private fun traceLabel(kind: ZygiskNativeTraceKind, fallback: String): UiText = when (kind) {
        ZygiskNativeTraceKind.ANONYMOUS_EXIT_HANDLER_CALLBACK -> text(ZygiskCopyKey.TRACE_ANONYMOUS_EXIT_HANDLER_CALLBACK)
        ZygiskNativeTraceKind.EXIT_HANDLER_GAP_NEAR_SYSTEM_RUNTIME -> text(ZygiskCopyKey.TRACE_EXIT_HANDLER_GAP_NEAR_SYSTEM_RUNTIME)
        ZygiskNativeTraceKind.EXIT_HANDLER_METADATA_DRIFT -> text(ZygiskCopyKey.TRACE_EXIT_HANDLER_METADATA_DRIFT)
        ZygiskNativeTraceKind.UNMAPPED_EXIT_HANDLER_CALLBACK -> text(ZygiskCopyKey.TRACE_UNMAPPED_EXIT_HANDLER_CALLBACK)
        ZygiskNativeTraceKind.ATEXIT_RUNTIME_DRIFT -> text(ZygiskCopyKey.TRACE_ATEXIT_RUNTIME_DRIFT)
        ZygiskNativeTraceKind.NEOZYGISK_DIRECTORY -> text(ZygiskCopyKey.TRACE_NEOZYGISK_DIRECTORY)
        ZygiskNativeTraceKind.NYAZYGISK_DIRECTORY -> text(ZygiskCopyKey.TRACE_NYAZYGISK_DIRECTORY)
        ZygiskNativeTraceKind.KAZEZYGISK_DIRECTORY -> text(ZygiskCopyKey.TRACE_KAZEZYGISK_DIRECTORY)
        ZygiskNativeTraceKind.NEOZYGISK_ENVIRONMENT_MARKER -> text(ZygiskCopyKey.TRACE_NEOZYGISK_ENVIRONMENT_MARKER)
        ZygiskNativeTraceKind.SUSPICIOUS_FD_TARGET -> text(ZygiskCopyKey.TRACE_SUSPICIOUS_FD_TARGET)
        ZygiskNativeTraceKind.HEAP_ENTROPY -> text(ZygiskCopyKey.TRACE_HEAP_ENTROPY)
        ZygiskNativeTraceKind.LINKER_HOOK -> text(ZygiskCopyKey.TRACE_LINKER_HOOK)
        ZygiskNativeTraceKind.NAMESPACE_BYPASS -> text(ZygiskCopyKey.TRACE_NAMESPACE_BYPASS)
        ZygiskNativeTraceKind.DANGLING_ACTIVE_PTHREAD_KEY_DESTRUCTOR -> text(ZygiskCopyKey.TRACE_DANGLING_ACTIVE_PTHREAD_KEY_DESTRUCTOR)
        ZygiskNativeTraceKind.STALE_PTHREAD_KEY_DESTRUCTOR -> text(ZygiskCopyKey.TRACE_STALE_PTHREAD_KEY_DESTRUCTOR)
        ZygiskNativeTraceKind.ANONYMOUS_PTHREAD_KEY_DESTRUCTOR -> text(ZygiskCopyKey.TRACE_ANONYMOUS_PTHREAD_KEY_DESTRUCTOR)
        ZygiskNativeTraceKind.DIRTY_SYSTEM_CODE_PAGES -> text(ZygiskCopyKey.TRACE_DIRTY_SYSTEM_CODE_PAGES)
        ZygiskNativeTraceKind.SOLIST_EMPTY_PATH_DRIFT -> text(ZygiskCopyKey.TRACE_SOLIST_EMPTY_PATH_DRIFT)
        ZygiskNativeTraceKind.MODULE_VISIBILITY_DRIFT -> text(ZygiskCopyKey.TRACE_MODULE_VISIBILITY_DRIFT)
        ZygiskNativeTraceKind.LINKER_COUNTER_DRIFT -> text(ZygiskCopyKey.TRACE_LINKER_COUNTER_DRIFT)
        ZygiskNativeTraceKind.LINKER_BLOCK_ALLOCATOR_DRIFT -> text(ZygiskCopyKey.TRACE_LINKER_BLOCK_ALLOCATOR_DRIFT)
        ZygiskNativeTraceKind.TRACER_PID -> text(ZygiskCopyKey.TRACE_TRACER_PID)
        ZygiskNativeTraceKind.SUSPICIOUS_THREAD -> text(ZygiskCopyKey.TRACE_SUSPICIOUS_THREAD)
        ZygiskNativeTraceKind.JIT_CACHE_DRIFT -> text(ZygiskCopyKey.TRACE_JIT_CACHE_DRIFT)
        ZygiskNativeTraceKind.EXECUTABLE_MAP_DRIFT -> text(ZygiskCopyKey.TRACE_EXECUTABLE_MAP_DRIFT)
        ZygiskNativeTraceKind.UNKNOWN -> literal(fallback)
    }
}
