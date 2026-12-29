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

package com.eltavine.duckdetector.features.virtualization.data.repository

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.capability.earlypreload.data.EarlyVirtualizationPreloadResult
import com.eltavine.duckdetector.capability.earlypreload.data.EarlyVirtualizationPreloadSignal
import com.eltavine.duckdetector.capability.helperprocess.data.SacrificialSyscallPackResult
import com.eltavine.duckdetector.capability.helperprocess.data.VirtualizationTrapResult
import com.eltavine.duckdetector.features.virtualization.data.probes.VirtualizationHostDetectionMethodKind
import com.eltavine.duckdetector.features.virtualization.data.probes.VirtualizationHostAppProbeResult
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopySeparator
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyText
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationImpact
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignal
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalSeverity
import com.eltavine.duckdetector.features.virtualization.domain.countArg
import com.eltavine.duckdetector.features.virtualization.domain.message
import com.eltavine.duckdetector.features.virtualization.domain.rawArg
import com.eltavine.duckdetector.features.virtualization.domain.textArg

internal fun VirtualizationRepository.buildPreloadSignals(preloadResult: EarlyVirtualizationPreloadResult): List<VirtualizationSignal> {
    if (!preloadResult.hasRun) return emptyList()
    return preloadResult.activeSignals.map { signal ->
        val detail = buildString {
            append("Source=startup preload")
            preloadResult.details.takeIf { it.isNotBlank() }?.let { detail ->
                append(" | ")
                append(detail)
            }
            preloadResult.mountNamespaceInode.takeIf { it.isNotBlank() }?.let {
                append(" | mnt_ns=")
                append(it)
            }
        }
        VirtualizationSignal(
            id = "virt_preload_${signal.key.lowercase()}",
            label = "Startup preload ${signal.label}",
            value = if (signal.isDanger) "Detected" else "Review",
            group = if (signal == EarlyVirtualizationPreloadSignal.NATIVE_BRIDGE) {
                VirtualizationSignalGroup.TRANSLATION
            } else {
                VirtualizationSignalGroup.RUNTIME
            },
            severity = if (signal.isDanger) {
                VirtualizationSignalSeverity.DANGER
            } else {
                VirtualizationSignalSeverity.WARNING
            },
            detail = detail,
            labelCopy = message(
                VirtualizationCopyId.SIGNAL_PRELOAD_FORMAT,
                textArg(message(preloadSignalLabelKey(signal))),
            ),
            valueCopy = message(
                if (signal.isDanger) VirtualizationCopyId.VALUE_DETECTED else VirtualizationCopyId.VALUE_REVIEW,
            ),
            detailCopy = message(
                VirtualizationCopyId.SIGNAL_PRELOAD_DETAIL,
                rawArg(detail.removePrefix("Source=startup preload")),
            ),
        )
    }
}

internal fun VirtualizationRepository.buildHostAppSignals(result: VirtualizationHostAppProbeResult): List<VirtualizationSignal> {
    return result.findings.map { finding ->
        val methodCopy = finding.methods.map { method ->
            val label: VirtualizationCopyText = when (method.kind) {
                VirtualizationHostDetectionMethodKind.PACKAGE_MANAGER ->
                    DomainCopyText.Literal(method.kind.label)
                VirtualizationHostDetectionMethodKind.FUSE_STAT ->
                    message(VirtualizationCopyId.HOST_METHOD_FUSE_STAT)
                VirtualizationHostDetectionMethodKind.NATIVE_DATA_STAT ->
                    message(VirtualizationCopyId.HOST_METHOD_NATIVE_DATA_STAT)
                VirtualizationHostDetectionMethodKind.SPECIAL_PATH ->
                    message(VirtualizationCopyId.HOST_METHOD_SPECIAL_PATH)
            }
            method.detail?.let { detail ->
                message(
                    VirtualizationCopyId.HOST_METHOD_DETAIL_FORMAT,
                    textArg(label),
                    rawArg(detail),
                )
            } ?: label
        }
        VirtualizationSignal(
            id = "virt_host_${finding.target.packageName}",
            label = finding.target.appName,
            value = "Corroboration",
            group = VirtualizationSignalGroup.HOST_APPS,
            severity = VirtualizationSignalSeverity.INFO,
            detail = finding.methods.joinToString(separator = "\n") { method ->
                method.detail?.let { "${method.kind.label}: $it" } ?: method.kind.label
            },
            detailMonospace = true,
            valueCopy = message(VirtualizationCopyId.VALUE_CORROBORATION),
            detailCopy = DomainCopyText.Join(methodCopy, VirtualizationCopySeparator.LINE),
        )
    }
}

internal fun VirtualizationRepository.buildHoneypotSignals(
    nativeTimingTrap: VirtualizationTrapResult,
    nativeSyscallParityTrap: VirtualizationTrapResult,
    asmCounterTrap: VirtualizationTrapResult,
    asmRawSyscallTrap: VirtualizationTrapResult,
    syscallPackResult: SacrificialSyscallPackResult,
): List<VirtualizationSignal> = buildList {
    addTrapSignal(
        "Native timing trap",
        "virt_trap_native_timing",
        nativeTimingTrap,
        VirtualizationCopyId.SIGNAL_LABEL_NATIVE_TIMING_TRAP,
        VirtualizationHoneypotKind.TIMING,
    )
    addTrapSignal(
        "Native syscall parity trap",
        "virt_trap_native_syscall_parity",
        nativeSyscallParityTrap,
        VirtualizationCopyId.SIGNAL_LABEL_NATIVE_SYSCALL_PARITY_TRAP,
        VirtualizationHoneypotKind.SYSCALL_PARITY,
    )
    addTrapSignal(
        "ASM counter trap",
        "virt_trap_asm_counter",
        asmCounterTrap,
        VirtualizationCopyId.SIGNAL_LABEL_ASM_COUNTER_TRAP,
        VirtualizationHoneypotKind.ASM_COUNTER,
    )
    addTrapSignal(
        "ASM raw syscall trap",
        "virt_trap_asm_syscall",
        asmRawSyscallTrap,
        VirtualizationCopyId.SIGNAL_LABEL_ASM_RAW_SYSCALL_TRAP,
        VirtualizationHoneypotKind.ASM_RAW_SYSCALL,
    )
    syscallPackResult.suspiciousItems.forEach { item ->
        add(
            VirtualizationSignal(
                id = "virt_trap_pack_${item.label.lowercase().replace(' ', '_')}",
                label = "Sacrificial ${item.label}",
                value = "${item.suspiciousAttempts}/${item.completedAttempts}",
                group = VirtualizationSignalGroup.HONEYPOT,
                severity = VirtualizationSignalSeverity.WARNING,
                detail = item.detail.ifBlank {
                    item.attempts.joinToString(separator = "\n") { attempt -> attempt.detail }
                },
                detailMonospace = true,
                labelCopy = message(
                    VirtualizationCopyId.SIGNAL_LABEL_SACRIFICIAL_FORMAT,
                    rawArg(item.label),
                ),
                valueCopy = message(
                    VirtualizationCopyId.SIGNAL_ATTEMPTS_FORMAT,
                    countArg(item.suspiciousAttempts),
                    countArg(item.completedAttempts),
                ),
                detailCopy = sacrificialItemSignalDetailCopy(item),
            ),
        )
    }
}

internal fun VirtualizationRepository.buildImpacts(
    signals: List<VirtualizationSignal>,
    hostAppResult: VirtualizationHostAppProbeResult,
): List<VirtualizationImpact> {
    if (signals.isEmpty()) {
        return listOf(
            VirtualizationImpact(
                text = "No direct emulator, AVF guest, translation, classpath, or consistency drift signal surfaced from the current app context.",
                severity = VirtualizationSignalSeverity.SAFE,
                copy = message(VirtualizationCopyId.IMPACT_CLEAR_SIGNALS),
            ),
        )
    }
    if (
        signals.none {
            it.severity == VirtualizationSignalSeverity.DANGER ||
                    it.severity == VirtualizationSignalSeverity.WARNING
        } &&
        hostAppResult.findings.isNotEmpty()
    ) {
        return listOf(
            VirtualizationImpact(
                text = "Known virtualization host apps are installed, but current process probes did not confirm guest or translated execution.",
                severity = VirtualizationSignalSeverity.INFO,
                copy = message(VirtualizationCopyId.IMPACT_HOST_ONLY_SIGNALS),
            ),
        )
    }
    return signals.take(5).map { signal ->
        val firstDetail = signal.detail?.takeIf { it.isNotBlank() }
            ?.lineSequence()?.firstOrNull().orEmpty()
        VirtualizationImpact(
            text = signal.label + if (firstDetail.isNotBlank()) ": $firstDetail" else "",
            severity = signal.severity,
            copy = if (firstDetail.isNotBlank()) {
                message(
                    VirtualizationCopyId.IMPACT_SIGNAL_DETAIL,
                    textArg(signal.labelCopy ?: DomainCopyText.Literal(signal.label)),
                    textArg(signal.detailCopy ?: DomainCopyText.Literal(firstDetail)),
                )
            } else {
                signal.labelCopy
            },
        )
    }
}

private fun MutableList<VirtualizationSignal>.addTrapSignal(
    label: String,
    id: String,
    result: VirtualizationTrapResult,
    labelKey: VirtualizationCopyId,
    kind: VirtualizationHoneypotKind,
) {
    if (!result.suspicious) return
    add(
        VirtualizationSignal(
            id = id,
            label = label,
            value = "${result.suspiciousAttempts}/${result.completedAttempts}",
            group = VirtualizationSignalGroup.HONEYPOT,
            severity = VirtualizationSignalSeverity.WARNING,
            detail = result.detail,
            detailMonospace = true,
            labelCopy = message(labelKey),
            valueCopy = message(
                VirtualizationCopyId.SIGNAL_ATTEMPTS_FORMAT,
                countArg(result.suspiciousAttempts),
                countArg(result.completedAttempts),
            ),
            detailCopy = trapDetailCopy(kind, result),
        ),
    )
}

private fun preloadSignalLabelKey(signal: EarlyVirtualizationPreloadSignal): VirtualizationCopyId {
    return when (signal) {
        EarlyVirtualizationPreloadSignal.QEMU_PROPERTY ->
            VirtualizationCopyId.SIGNAL_PRELOAD_QEMU_PROPERTY
        EarlyVirtualizationPreloadSignal.EMULATOR_HARDWARE ->
            VirtualizationCopyId.SIGNAL_PRELOAD_EMULATOR_HARDWARE
        EarlyVirtualizationPreloadSignal.DEVICE_NODE ->
            VirtualizationCopyId.SIGNAL_PRELOAD_DEVICE_NODE
        EarlyVirtualizationPreloadSignal.AVF_RUNTIME -> VirtualizationCopyId.SIGNAL_PRELOAD_AVF_RUNTIME
        EarlyVirtualizationPreloadSignal.AUTHFS_RUNTIME ->
            VirtualizationCopyId.SIGNAL_PRELOAD_AUTHFS_RUNTIME
        EarlyVirtualizationPreloadSignal.NATIVE_BRIDGE ->
            VirtualizationCopyId.SIGNAL_PRELOAD_NATIVE_BRIDGE
    }
}

internal fun severityPriority(severity: VirtualizationSignalSeverity): Int {
    return when (severity) {
        VirtualizationSignalSeverity.DANGER -> 0
        VirtualizationSignalSeverity.WARNING -> 1
        VirtualizationSignalSeverity.INFO -> 2
        VirtualizationSignalSeverity.SAFE -> 3
    }
}

internal fun groupPriority(group: VirtualizationSignalGroup): Int {
    return when (group) {
        VirtualizationSignalGroup.ENVIRONMENT -> 0
        VirtualizationSignalGroup.TRANSLATION -> 1
        VirtualizationSignalGroup.RUNTIME -> 2
        VirtualizationSignalGroup.CONSISTENCY -> 3
        VirtualizationSignalGroup.HONEYPOT -> 4
        VirtualizationSignalGroup.HOST_APPS -> 5
    }
}
