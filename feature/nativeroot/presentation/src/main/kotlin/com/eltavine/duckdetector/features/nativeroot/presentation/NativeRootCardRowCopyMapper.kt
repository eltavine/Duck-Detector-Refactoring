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

package com.eltavine.duckdetector.features.nativeroot.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.nativeroot.presentation.copy.NativeRootCopyKey
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFinding
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethod
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodResult
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootReport
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootStage
import com.eltavine.duckdetector.features.nativeroot.presentation.model.NativeRootDetailRowCopy
import com.eltavine.duckdetector.features.nativeroot.presentation.model.NativeRootDetailRowModel

private fun m(key: NativeRootCopyKey, vararg args: TextArg): UiText = UiText.Message(key, args.toList())
private fun lit(value: String): UiText = UiText.Literal(value)

internal fun methodLabel(method: NativeRootMethod): UiText = m(
    when (method) {
        NativeRootMethod.KSU_READONLY_SUPERCALL -> NativeRootCopyKey.ROW_KSU_SUPERCALL
        NativeRootMethod.NR_SUPERCALL_PROBE -> NativeRootCopyKey.METHOD_ROW_NR_SUPERCALL
        NativeRootMethod.KERNELPATCH_SUPERKEY -> NativeRootCopyKey.METHOD_ROW_SUPERKEY
        NativeRootMethod.DEVPTS_PERMISSION_CHECK -> NativeRootCopyKey.METHOD_ROW_DEVPTS
        NativeRootMethod.PERMISSION_BOUNDARY_CHECK -> NativeRootCopyKey.METHOD_ROW_PERMISSION_BOUNDARY
        NativeRootMethod.PRCTL_PROBE -> NativeRootCopyKey.ROW_KERNELSU_PRCTL
        NativeRootMethod.SUSFS_SIDE_CHANNEL -> NativeRootCopyKey.ROW_SUSFS
        NativeRootMethod.SELF_PROCESS_IOC -> NativeRootCopyKey.ROW_SELF_PROCESS_IOC
        NativeRootMethod.ISOLATED_MOUNT_DRIFT -> NativeRootCopyKey.ROW_ISOLATED_MOUNT_DRIFT
        NativeRootMethod.KSU_MANAGER_FINGERPRINT -> NativeRootCopyKey.ROW_MANAGER_FINGERPRINT
        NativeRootMethod.KSU_THRONE_HUNT -> NativeRootCopyKey.ROW_THRONE_HUNT
        NativeRootMethod.RUNTIME_ARTIFACTS -> NativeRootCopyKey.ROW_RUNTIME_PATHS
        NativeRootMethod.CGROUP_LEAKAGE -> NativeRootCopyKey.ROW_CGROUP_LEAKAGE
        NativeRootMethod.KERNEL_TRACES -> NativeRootCopyKey.METHOD_ROW_KERNEL_TRACES
        NativeRootMethod.PROPERTY_RESIDUE -> NativeRootCopyKey.METHOD_ROW_PROPERTY_RESIDUE
        NativeRootMethod.TEMP_ROOT_ARTIFACTS -> NativeRootCopyKey.METHOD_ROW_TEMP_ROOT
        NativeRootMethod.NATIVE_LIBRARY -> NativeRootCopyKey.METHOD_ROW_NATIVE_LIBRARY
        NativeRootMethod.SIGNAL_SUMMARY -> NativeRootCopyKey.METHOD_ROW_SIGNAL_SUMMARY
        NativeRootMethod.KSU_WRAPPER_REFERENCE_LEAK -> NativeRootCopyKey.METHOD_ROW_WRAPPER_LEAK
        NativeRootMethod.SELF_UIDS -> NativeRootCopyKey.METHOD_ROW_SELF_UIDS
        NativeRootMethod.PRIVILEGED_IDENTITY -> NativeRootCopyKey.METHOD_ROW_PRIVILEGED_IDENTITY
        NativeRootMethod.SOCK_DIAG -> NativeRootCopyKey.METHOD_ROW_SOCK_DIAG
        NativeRootMethod.PAGE_PAIR -> NativeRootCopyKey.METHOD_ROW_PAGE_PAIR
    },
)

private fun findingCopy(finding: NativeRootFinding): NativeRootDetailRowCopy {
    val typed = finding.copy
    return NativeRootDetailRowCopy(
        label = typed?.label?.toCopyText() ?: lit(finding.label),
        value = typed?.value?.toCopyText() ?: lit(finding.value),
        detail = finding.detail?.let { typed?.detail?.toCopyText() ?: lit(it) },
    )
}

internal val nativePlaceholderKeys = listOf(
    NativeRootCopyKey.ROW_KSU_SUPERCALL, NativeRootCopyKey.ROW_KERNELSU_PRCTL,
    NativeRootCopyKey.ROW_KSU_FACCESSAT, NativeRootCopyKey.ROW_SUSFS,
)
internal val runtimePlaceholderKeys = listOf(
    NativeRootCopyKey.ROW_SELF_PROCESS_IOC, NativeRootCopyKey.ROW_ISOLATED_MOUNT_DRIFT,
    NativeRootCopyKey.ROW_THRONE_HUNT, NativeRootCopyKey.ROW_MANAGER_FINGERPRINT,
    NativeRootCopyKey.ROW_RUNTIME_PATHS, NativeRootCopyKey.ROW_ROOT_PROCESSES,
    NativeRootCopyKey.ROW_CGROUP_LEAKAGE,
)
internal val kernelPlaceholderKeys = listOf(
    NativeRootCopyKey.ROW_KERNEL_SYMBOLS, NativeRootCopyKey.ROW_KERNEL_MODULES, NativeRootCopyKey.ROW_KERNEL_IDENTITY,
)
internal val propertyPlaceholderKeys = listOf(NativeRootCopyKey.ROW_ROOT_PROPERTIES)

internal val methodPlaceholderKeys = listOf(
    NativeRootCopyKey.ROW_KSU_SUPERCALL, NativeRootCopyKey.ROW_KERNELSU_PRCTL,
    NativeRootCopyKey.METHOD_ROW_KSU_TIMING, NativeRootCopyKey.METHOD_ROW_SYSCALL_TIMING,
    NativeRootCopyKey.ROW_SUSFS, NativeRootCopyKey.ROW_SELF_PROCESS_IOC, NativeRootCopyKey.ROW_ISOLATED_MOUNT_DRIFT,
    NativeRootCopyKey.ROW_THRONE_HUNT, NativeRootCopyKey.ROW_MANAGER_FINGERPRINT, NativeRootCopyKey.ROW_RUNTIME_PATHS,
    NativeRootCopyKey.ROW_CGROUP_LEAKAGE, NativeRootCopyKey.METHOD_ROW_KERNEL_TRACES,
    NativeRootCopyKey.METHOD_ROW_PROPERTY_RESIDUE, NativeRootCopyKey.METHOD_ROW_TEMP_ROOT,
    NativeRootCopyKey.METHOD_ROW_NATIVE_LIBRARY, NativeRootCopyKey.METHOD_ROW_SIGNAL_SUMMARY,
)

private fun placeholderValueKey(report: NativeRootReport): NativeRootCopyKey = when (report.stage) {
    NativeRootStage.FAILED -> NativeRootCopyKey.VALUE_ERROR
    else -> NativeRootCopyKey.VALUE_PENDING
}

private fun placeholderCopy(row: NativeRootDetailRowModel, report: NativeRootReport, labelKey: NativeRootCopyKey?): NativeRootDetailRowCopy =
    NativeRootDetailRowCopy(
        label = labelKey?.let { m(it) } ?: lit(row.label),
        value = m(placeholderValueKey(report)),
    )

internal fun typedNativeRows(rows: List<NativeRootDetailRowModel>, report: NativeRootReport): List<NativeRootDetailRowModel> {
    val findings = report.directFindings.sortedBy { it.label }
    if (report.stage != NativeRootStage.READY) {
        return rows.mapIndexed { index, row -> row.copy(copy = placeholderCopy(row, report, nativePlaceholderKeys.getOrNull(index))) }
    }
    var index = 0
    return rows.map { row ->
        val copy = when {
            index < findings.size -> findingCopy(findings[index++])
            else -> NativeRootDetailRowCopy(
                label = m(NativeRootCopyKey.ROW_KSU_SUPERCALL),
                value = m(NativeRootCopyKey.VALUE_BLOCKED_BY_SECCOMP),
                detail = m(NativeRootCopyKey.ROW_KSU_BLOCKED_DETAIL),
            )
        }
        row.copy(copy = copy)
    }
}

internal fun typedFindingRows(
    rows: List<NativeRootDetailRowModel>,
    report: NativeRootReport,
    findings: List<NativeRootFinding>,
    placeholderKeys: List<NativeRootCopyKey>,
): List<NativeRootDetailRowModel> {
    if (report.stage != NativeRootStage.READY) {
        return rows.mapIndexed { index, row -> row.copy(copy = placeholderCopy(row, report, placeholderKeys.getOrNull(index))) }
    }
    val sorted = findings.sortedBy { it.label }
    return rows.mapIndexed { index, row ->
        row.copy(copy = sorted.getOrNull(index)?.let(::findingCopy) ?: litCopy(row))
    }
}

private fun litCopy(row: NativeRootDetailRowModel) = NativeRootDetailRowCopy(
    label = lit(row.label),
    value = lit(row.value),
    detail = row.detail?.let(::lit),
)

private fun resultCopy(result: NativeRootMethodResult, row: NativeRootDetailRowModel): NativeRootDetailRowCopy {
    val typed = result.copy
    return NativeRootDetailRowCopy(
        label = typed?.label?.toCopyText() ?: methodLabel(result.method),
        value = typed?.summary?.toCopyText() ?: lit(row.value),
        detail = typed?.detail?.toCopyText() ?: row.detail?.let(::lit),
        hiddenCopyText = row.hiddenCopyText?.let(::lit),
    )
}

internal fun typedMethodRows(rows: List<NativeRootDetailRowModel>, report: NativeRootReport): List<NativeRootDetailRowModel> {
    if (report.stage != NativeRootStage.READY) {
        val valueKey = when (report.stage) {
            NativeRootStage.FAILED -> NativeRootCopyKey.VALUE_FAILED
            else -> NativeRootCopyKey.VALUE_PENDING
        }
        return rows.mapIndexed { index, row ->
            val labelKey = methodPlaceholderKeys.getOrNull(index)
            row.copy(
                copy = NativeRootDetailRowCopy(
                    label = labelKey?.let { m(it) } ?: lit(row.label),
                    value = m(valueKey),
                ),
            )
        }
    }
    val results = report.methods + wrapperLeakMethod(report.wrapperLeak)
    return rows.mapIndexed { index, row ->
        when {
            row.copy != null -> row
            index < results.size -> row.copy(copy = resultCopy(results[index], row))
            else -> row.copy(copy = litCopy(row))
        }
    }
}
