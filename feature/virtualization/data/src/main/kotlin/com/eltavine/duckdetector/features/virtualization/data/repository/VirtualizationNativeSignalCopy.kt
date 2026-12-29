/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.eltavine.duckdetector.features.virtualization.data.repository

import com.eltavine.duckdetector.capability.helperprocess.data.VirtualizationNativeFinding
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyText
import com.eltavine.duckdetector.features.virtualization.domain.message
import com.eltavine.duckdetector.features.virtualization.domain.rawArg

internal data class NativeFindingCopy(
    val label: VirtualizationCopyText? = null,
    val value: VirtualizationCopyText? = null,
    val detail: VirtualizationCopyText? = null,
    val isGraphicsRenderer: Boolean = false,
)

internal fun nativeFindingCopy(finding: VirtualizationNativeFinding): NativeFindingCopy {
    return when (finding.label) {
        "ro.kernel.qemu" -> NativeFindingCopy(
            value = if (finding.value == "Guest") message(VirtualizationCopyId.VALUE_GUEST) else null,
            detail = if (
                finding.detail == "ro.kernel.qemu=1 is a direct emulator guest property."
            ) {
                message(VirtualizationCopyId.SIGNAL_DETAIL_KERNEL_QEMU)
            } else {
                null
            },
        )
        "QEMU guest properties" -> NativeFindingCopy(
            label = message(VirtualizationCopyId.SIGNAL_LABEL_QEMU_GUEST_PROPERTIES),
            value = if (finding.value == "Present") message(VirtualizationCopyId.VALUE_PRESENT) else null,
        )
        "Emulator hardware props" -> NativeFindingCopy(
            label = message(VirtualizationCopyId.SIGNAL_LABEL_EMULATOR_HARDWARE_PROPS),
            value = if (finding.value == "goldfish/ranchu") {
                message(VirtualizationCopyId.VALUE_GOLDFISH_RANCHU)
            } else {
                null
            },
        )
        "ro.dalvik.vm.native.bridge" -> NativeFindingCopy(
            detail = if (finding.detail == "ART native bridge is configured for translated execution.") {
                message(VirtualizationCopyId.SIGNAL_NATIVE_BRIDGE_DETAIL)
            } else {
                null
            },
        )
        "Hypervisor capability" -> NativeFindingCopy(
            label = message(VirtualizationCopyId.SIGNAL_LABEL_HYPERVISOR_CAPABILITY),
            detail = if (
                finding.detail == "Capability-only signal. It does not imply the current process is inside a guest."
            ) {
                message(VirtualizationCopyId.SIGNAL_HYPERVISOR_CAPABILITY_DETAIL)
            } else {
                null
            },
        )
        "Emulator device node" -> NativeFindingCopy(
            label = message(VirtualizationCopyId.SIGNAL_LABEL_EMULATOR_DEVICE_NODE),
            detail = if (finding.detail.startsWith("Current app context can see emulator device node: ")) {
                message(
                    VirtualizationCopyId.SIGNAL_EMULATOR_DEVICE_NODE_DETAIL,
                    rawArg(finding.value),
                )
            } else {
                null
            },
        )
        "Cmdline native bridge" -> NativeFindingCopy(
            label = message(VirtualizationCopyId.SIGNAL_LABEL_CMDLINE_NATIVE_BRIDGE),
            value = if (finding.value == "Present") message(VirtualizationCopyId.VALUE_PRESENT) else null,
        )
        "Mapped translation library" -> NativeFindingCopy(
            label = message(VirtualizationCopyId.SIGNAL_LABEL_MAPPED_TRANSLATION_LIBRARY),
        )
        "FD target translation residue" -> NativeFindingCopy(
            label = message(VirtualizationCopyId.SIGNAL_LABEL_FD_TRANSLATION_RESIDUE),
        )
        "Mapped emulator library" -> NativeFindingCopy(
            label = message(VirtualizationCopyId.SIGNAL_LABEL_MAPPED_EMULATOR_LIBRARY),
            value = if (finding.value == "Present") message(VirtualizationCopyId.VALUE_PRESENT) else null,
        )
        "AVF runtime" -> NativeFindingCopy(
            label = message(VirtualizationCopyId.SIGNAL_LABEL_AVF_RUNTIME),
            value = if (finding.value == "Present") message(VirtualizationCopyId.VALUE_PRESENT) else null,
            detail = when (finding.detail) {
                "Multiple AVF or Microdroid runtime tokens were visible from /proc/self/maps." ->
                    message(VirtualizationCopyId.SIGNAL_AVF_MULTIPLE_TOKEN_DETAIL)
                "Mount table contains authfs together with additional AVF or Microdroid tokens." ->
                    message(VirtualizationCopyId.SIGNAL_AVF_MOUNT_TOKEN_DETAIL)
                else -> null
            },
        )
        "Mount anchor artifact" -> NativeFindingCopy(
            label = message(VirtualizationCopyId.SIGNAL_LABEL_MOUNT_ANCHOR_ARTIFACT),
        )
        "authfs runtime" -> NativeFindingCopy(
            label = message(VirtualizationCopyId.SIGNAL_LABEL_AUTHFS_RUNTIME),
            value = if (finding.value == "Present") message(VirtualizationCopyId.VALUE_PRESENT) else null,
            detail = if (finding.detail == "authfs mount was visible from /proc/self/mountinfo.") {
                message(VirtualizationCopyId.SIGNAL_AUTHFS_RUNTIME_DETAIL)
            } else {
                null
            },
        )
        "FD target runtime artifact" -> NativeFindingCopy(
            label = message(VirtualizationCopyId.SIGNAL_LABEL_FD_RUNTIME_ARTIFACT),
            value = if (finding.value == "Present") message(VirtualizationCopyId.VALUE_PRESENT) else null,
        )
        "Graphics renderer" -> NativeFindingCopy(
            label = message(VirtualizationCopyId.SIGNAL_LABEL_GRAPHICS_RENDERER),
            value = when (finding.value) {
                "Detected" -> message(VirtualizationCopyId.VALUE_DETECTED)
                "SwiftShader" -> message(VirtualizationCopyId.VALUE_SWIFTSHADER)
                else -> null
            },
            isGraphicsRenderer = true,
        )
        else -> NativeFindingCopy()
    }
}
