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

package com.eltavine.duckdetector.features.memory.data.repository

import com.eltavine.duckdetector.features.memory.data.native.MemoryFindingCoverage
import com.eltavine.duckdetector.features.memory.data.native.MemoryNativeSnapshot
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodDetail
import com.eltavine.duckdetector.features.memory.domain.MemoryMethod
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodOutcome
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodResult
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodSummary

internal fun buildMemoryMethods(snapshot: MemoryNativeSnapshot): List<MemoryMethodResult> {
    val mapsGapDetected = snapshot.findings.any {
        it.section == "MAPS" && it.category == "MAPS_GAP" && it.severity == "HIGH"
    }
    val nativeMapsReview = snapshot.findings.any {
        it.section == "MAPS" && it.category in setOf("MAPS_GAP", "PROCFS_READ_TIMING") &&
            it.severity == "MEDIUM"
    }
    val legacyMapsDetected = snapshot.findings.any {
        it.label == "Framework JAR mapped inode differs" ||
            it.label == "Executable system mapping inode differs" ||
            it.label == "Executable other mapping inode differs" ||
            it.label == "Own executable text differs" ||
            it.label == "System executable text differs" ||
            it.label == "ART ODEX inlining option observed" ||
            it.label == "Legacy Zygisk argv marker" ||
            it.label == "Multiple Android 10 anonymous zygote JIT mappings" ||
            (it.label.startsWith("Multiple ART ") && it.label.endsWith(" cache backing inodes"))
    }
    val legacyMapsSupport = snapshot.findings.any {
        if (it.coverage != MemoryFindingCoverage.UNSPECIFIED) {
            return@any it.coverage == MemoryFindingCoverage.INCOMPLETE && it.section == "MAPS"
        }
        // Compatibility with old snapshots lacking structured coverage.
        it.label == "Own executable text unavailable" ||
            it.label == "System executable text unavailable" ||
            it.label == "Legacy Zygisk stack unavailable" ||
            it.label == "Framework JAR backing identity unavailable" ||
            it.label == "Executable system mapping backing unavailable" ||
            it.label == "Executable other mapping backing unavailable" ||
            it.label == "Framework JAR mapped device differs" ||
            it.label == "ART ODEX coverage limited" ||
            it.label == "Executable mapping device differs" ||
            it.label == "Executable mapping coverage limited" ||
            it.label.contains("cache view identity differs")
    }
    val legacyRuntimeDetected = snapshot.findings.any {
        it.label == "NativeTest NativeBridgeError positive" ||
            it.label == "NativeTest NativeBridge VM pointer delta positive" ||
            it.label == "NativeTest FindUnload abnormal soinfo address" ||
            it.label == "NativeTest hardware breakpoint anomaly" ||
            it.label == "Continuous own executable text modified" ||
            it.label == "Continuous build text checksum differs" ||
            it.label == "Continuous hardware breakpoint anomaly" ||
            it.label == "Observed proc mem access" ||
            it.label == "Continuous thread TracerPid"
    }
    val legacyRuntimeReview = snapshot.findings.any {
        it.label == "Debugger link map mismatch" ||
            it.label == "Child hardware debug registers configured"
    }
    val legacyRuntimeSupport = snapshot.findings.any {
        if (it.coverage != MemoryFindingCoverage.UNSPECIFIED) {
            return@any it.coverage == MemoryFindingCoverage.INCOMPLETE &&
                it.section in setOf("LINKER", "RUNTIME") && it.category != "JNI_TABLES"
        }
        it.label == "NativeBridge state unavailable" ||
            it.label == "Debugger link map unavailable" ||
            it.label == "Child hardware debug unavailable" ||
            it.label == "Soinfo allocator unavailable" ||
            it.label == "Soinfo allocator partial coverage" ||
            it.label == "NativeTest FindUnload unavailable" ||
            it.label == "VM options unavailable" ||
            it.label == "Child hardware SETREGSET unavailable" ||
            it.label == "Continuous AntiDebug unavailable" ||
            it.label == "Continuous AntiDebug coverage incomplete" ||
            it.label == "Continuous self-text unavailable" ||
            it.label == "Continuous build text checksum unavailable" ||
            it.label == "Continuous hardware breakpoint unavailable"
    }
    val legacyRuntimeObserved = snapshot.findings.any {
        it.label == "Android NativeBridge runtime state" ||
            it.label == "Child hardware debug registers observed" ||
            it.label == "VM options observation" ||
            it.label == "Soinfo allocator order observed" ||
            it.label == "Soinfo allocator order gaps"
    }

    val jni = snapshot.findings.singleOrNull { it.section == "LINKER" && it.category == "JNI_TABLES" }

    val gotPltSummary: MemoryMethodSummary = when {
        snapshot.gotPltHook -> MemoryMethodSummary.Mismatch
        !snapshot.hookChecksRan -> MemoryMethodSummary.Unavailable
        else -> MemoryMethodSummary.Clean
    }
    val entrySummary: MemoryMethodSummary = when {
        snapshot.inlineHook || snapshot.prologueModified -> MemoryMethodSummary.HookLike
        snapshot.trampoline -> MemoryMethodSummary.JumpEntry
        !snapshot.hookChecksRan -> MemoryMethodSummary.Unavailable
        !snapshot.entryChecksSupported -> MemoryMethodSummary.UnsupportedAbi
        else -> MemoryMethodSummary.Clean
    }
    val elfSummary: MemoryMethodSummary = when {
        snapshot.externalViewModified -> MemoryMethodSummary.ExternalMismatch
        snapshot.elfTextModified -> MemoryMethodSummary.CrcMismatch
        snapshot.elfTextCheckedCount == 0 -> MemoryMethodSummary.Unavailable
        snapshot.elfTextUnverifiedCount > 0 -> MemoryMethodSummary.CheckedUnverified(
            snapshot.elfTextCheckedCount,
            snapshot.elfTextUnverifiedCount,
        )
        snapshot.externalViewAvailable -> MemoryMethodSummary.ExternalVerified(snapshot.elfTextCheckedCount)
        else -> MemoryMethodSummary.InProcClean(snapshot.elfTextCheckedCount)
    }
    val jumpSummary: MemoryMethodSummary = when {
        snapshot.crossSegmentJump -> MemoryMethodSummary.Hits(snapshot.crossSegmentJumpCount)
        !snapshot.jumpScanSupported -> MemoryMethodSummary.UnsupportedAbi
        !snapshot.jumpScanAvailable -> MemoryMethodSummary.Unavailable
        else -> MemoryMethodSummary.Clean
    }
    val mapsSummary: MemoryMethodSummary = when {
        snapshot.writableExec || snapshot.anonymousExec || snapshot.sharedDirtyExec ||
            snapshot.systemCopyModified || legacyMapsDetected || mapsGapDetected -> MemoryMethodSummary.Anomaly
        snapshot.swappedExec || snapshot.systemCopyUnverified || nativeMapsReview -> MemoryMethodSummary.Review
        legacyMapsSupport -> MemoryMethodSummary.ObservationPartial
        else -> MemoryMethodSummary.Clean
    }
    val fdSummary: MemoryMethodSummary = when {
        snapshot.deletedSo || snapshot.suspiciousMemfd -> MemoryMethodSummary.Suspicious
        snapshot.execAshmem || snapshot.devZeroExec -> MemoryMethodSummary.Review
        else -> MemoryMethodSummary.Clean
    }
    val signalSummary: MemoryMethodSummary = when {
        snapshot.fridaSignal || snapshot.anonymousSignal -> MemoryMethodSummary.Suspicious
        snapshot.signalHandler -> MemoryMethodSummary.Review
        else -> MemoryMethodSummary.Clean
    }
    val loaderSummary: MemoryMethodSummary = when {
        snapshot.hiddenModule || snapshot.deletedLibrary || legacyRuntimeDetected -> MemoryMethodSummary.Mismatch
        snapshot.mapsOnlyModule || snapshot.vdsoRemapped || snapshot.vdsoUnusualBase ||
            legacyRuntimeReview -> MemoryMethodSummary.Review
        legacyRuntimeSupport -> MemoryMethodSummary.ObservationPartial
        legacyRuntimeObserved -> MemoryMethodSummary.Observation
        else -> MemoryMethodSummary.Clean
    }
    val jniSummary: MemoryMethodSummary = when {
        jni == null -> MemoryMethodSummary.Unavailable
        jni.severity == "MEDIUM" -> MemoryMethodSummary.Review
        jni.coverage != MemoryFindingCoverage.UNSPECIFIED || jni.severity != "LOW" ->
            MemoryMethodSummary.ObservationPartial
        else -> MemoryMethodSummary.Observation
    }
    return listOf(
        MemoryMethodResult(
            method = MemoryMethod.GOT_PLT_RESOLUTION,
            summary = gotPltSummary.canonicalText(),
            outcome = when {
                snapshot.gotPltHook -> MemoryMethodOutcome.DETECTED
                !snapshot.hookChecksRan -> MemoryMethodOutcome.SUPPORT
                else -> MemoryMethodOutcome.CLEAN
            },
            detail = "Checks whether critical libc and linker symbols still resolve into their expected native modules and whether loaded PT_GNU_RELRO segments were replaced anonymously while stashing their displaced file-backed VMAs.",
            summaryCopy = gotPltSummary,
            detailCopy = MemoryMethodDetail.GOT_PLT_RESOLUTION,
        ),
        MemoryMethodResult(
            method = MemoryMethod.ENTRY_PROLOGUE,
            summary = entrySummary.canonicalText(),
            outcome = when {
                snapshot.inlineHook || snapshot.prologueModified -> MemoryMethodOutcome.DETECTED
                snapshot.trampoline -> MemoryMethodOutcome.REVIEW
                !snapshot.hookChecksRan || !snapshot.entryChecksSupported -> MemoryMethodOutcome.SUPPORT
                else -> MemoryMethodOutcome.CLEAN
            },
            detail = "Looks for branch-heavy entry bytes and trampoline-style handoff patterns at sensitive function starts. The byte patterns are arm64 and x86_64 instructions, so other ABIs report this check as unsupported.",
            summaryCopy = entrySummary,
            detailCopy = MemoryMethodDetail.ENTRY_PROLOGUE,
        ),
        MemoryMethodResult(
            method = MemoryMethod.ELF_TEXT_CRC,
            summary = elfSummary.canonicalText(),
            outcome = when {
                snapshot.externalViewModified || snapshot.elfTextModified -> MemoryMethodOutcome.DETECTED
                snapshot.elfTextCheckedCount == 0 || snapshot.elfTextUnverifiedCount > 0 ->
                    MemoryMethodOutcome.SUPPORT
                else -> MemoryMethodOutcome.CLEAN
            },
            detail = "Compares libc.so, libart.so, and linker executable PT_LOAD segments against verified backing ELF files via fault-safe pipe reads and child process_vm_readv external view.",
            summaryCopy = elfSummary,
            detailCopy = MemoryMethodDetail.ELF_TEXT_CRC,
        ),
        MemoryMethodResult(
            method = MemoryMethod.CROSS_SEGMENT_JUMPS,
            summary = jumpSummary.canonicalText(),
            outcome = when {
                snapshot.crossSegmentJump -> MemoryMethodOutcome.DETECTED
                !snapshot.jumpScanSupported || !snapshot.jumpScanAvailable -> MemoryMethodOutcome.SUPPORT
                else -> MemoryMethodOutcome.CLEAN
            },
            detail = "Scans verified core system ELF executable sections for B/BL branches and named code segments for X16/X17 indirect branches targeting anonymous, memfd, or ashmem executable trampolines. Instruction decoding is arm64-only; other ABIs report this check as unsupported.",
            summaryCopy = jumpSummary,
            detailCopy = MemoryMethodDetail.CROSS_SEGMENT_JUMPS,
        ),
        MemoryMethodResult(
            method = MemoryMethod.MAPS_SMAPS,
            summary = mapsSummary.canonicalText(),
            outcome = when {
                snapshot.writableExec || snapshot.anonymousExec || snapshot.sharedDirtyExec ||
                    snapshot.systemCopyModified || legacyMapsDetected || mapsGapDetected -> MemoryMethodOutcome.DETECTED
                snapshot.swappedExec || snapshot.systemCopyUnverified || nativeMapsReview -> MemoryMethodOutcome.REVIEW
                legacyMapsSupport -> MemoryMethodOutcome.SUPPORT
                else -> MemoryMethodOutcome.CLEAN
            },
            detail = "Scans non-ART executable mappings for writable or anonymous code, shared-dirty system code and swapped pages, compares privately copied system code with its file, cross-checks inherited maps gaps with native VMA probes in a disposable child, and observes paired procfs read timing.",
            summaryCopy = mapsSummary,
            detailCopy = MemoryMethodDetail.MAPS_SMAPS,
        ),
        MemoryMethodResult(
            method = MemoryMethod.FD_BACKED_CODE,
            summary = fdSummary.canonicalText(),
            outcome = when {
                snapshot.deletedSo || snapshot.suspiciousMemfd -> MemoryMethodOutcome.DETECTED
                snapshot.execAshmem || snapshot.devZeroExec -> MemoryMethodOutcome.REVIEW
                else -> MemoryMethodOutcome.CLEAN
            },
            detail = "Cross-checks executable mappings and live file descriptors for deleted libraries, memfd loaders, ashmem, and /dev/zero execution.",
            summaryCopy = fdSummary,
            detailCopy = MemoryMethodDetail.FD_BACKED_CODE,
        ),
        MemoryMethodResult(
            method = MemoryMethod.SIGNAL_HANDLERS,
            summary = signalSummary.canonicalText(),
            outcome = when {
                snapshot.fridaSignal || snapshot.anonymousSignal -> MemoryMethodOutcome.DETECTED
                snapshot.signalHandler -> MemoryMethodOutcome.REVIEW
                else -> MemoryMethodOutcome.CLEAN
            },
            detail = "Enumerates SIGTRAP/SIGBUS/SIGSEGV/SIGILL handlers and checks whether they point into anonymous or loader-suspicious memory.",
            summaryCopy = signalSummary,
            detailCopy = MemoryMethodDetail.SIGNAL_HANDLERS,
        ),
        MemoryMethodResult(
            method = MemoryMethod.LOADER_VISIBILITY,
            summary = loaderSummary.canonicalText(),
            outcome = when {
                snapshot.hiddenModule || snapshot.deletedLibrary || legacyRuntimeDetected -> MemoryMethodOutcome.DETECTED
                snapshot.mapsOnlyModule || snapshot.vdsoRemapped || snapshot.vdsoUnusualBase || legacyRuntimeReview -> MemoryMethodOutcome.REVIEW
                legacyRuntimeSupport -> MemoryMethodOutcome.SUPPORT
                else -> MemoryMethodOutcome.CLEAN
            },
            detail = if (snapshot.vdsoChecksRan) {
                "Compares /proc/self/maps against dl_iterate_phdr and sanity-checks the current process [vdso] view."
            } else {
                "Compares /proc/self/maps against dl_iterate_phdr. The kernel mapped no vDSO into this process, which is normal for 32-bit processes on kernels built without a compat vDSO, so there was no [vdso] view to check."
            },
            summaryCopy = loaderSummary,
            detailCopy = if (snapshot.vdsoChecksRan) {
                MemoryMethodDetail.LOADER_VISIBILITY
            } else {
                MemoryMethodDetail.LOADER_VISIBILITY_NO_VDSO
            },
        ),
        MemoryMethodResult(
            method = MemoryMethod.JNI_TABLES,
            summary = when {
                jni == null -> "Unavailable"
                jni.severity == "MEDIUM" -> "Review dispatch targets"
                jni.coverage != MemoryFindingCoverage.UNSPECIFIED || jni.severity != "LOW" -> "Partial observation"
                else -> "Observed"
            },
            outcome = when {
                jni == null -> MemoryMethodOutcome.SUPPORT
                jni.severity == "MEDIUM" -> MemoryMethodOutcome.REVIEW
                jni.coverage != MemoryFindingCoverage.UNSPECIFIED || jni.severity != "LOW" -> MemoryMethodOutcome.SUPPORT
                else -> MemoryMethodOutcome.CLEAN
            },
            detail = jni?.detail ?: "JNI function tables were not sampled.",
            summaryCopy = jniSummary,
            detailCopy = if (jni == null) MemoryMethodDetail.JNI_TABLES_UNAVAILABLE else null,
            detailText = jni?.copy?.detail,
        ),
    )
}

/** Canonical English summary retained for export; presentation resolves typed summaries via copy. */
private fun MemoryMethodSummary.canonicalText(): String = when (this) {
    MemoryMethodSummary.Mismatch -> "Mismatch"
    MemoryMethodSummary.Unavailable -> "Unavailable"
    MemoryMethodSummary.Clean -> "Clean"
    MemoryMethodSummary.HookLike -> "Hook-like"
    MemoryMethodSummary.JumpEntry -> "Jump entry"
    MemoryMethodSummary.UnsupportedAbi -> "Unsupported ABI"
    MemoryMethodSummary.ExternalMismatch -> "External mismatch"
    MemoryMethodSummary.CrcMismatch -> "CRC mismatch"
    is MemoryMethodSummary.CheckedUnverified -> "$checked checked · $unverified unverified"
    is MemoryMethodSummary.ExternalVerified -> "$count ext-verified"
    is MemoryMethodSummary.InProcClean -> "$count in-proc clean"
    is MemoryMethodSummary.Hits -> "$count hit(s)"
    MemoryMethodSummary.Anomaly -> "Anomaly"
    MemoryMethodSummary.Review -> "Review"
    MemoryMethodSummary.ObservationPartial -> "Observation / partial coverage"
    MemoryMethodSummary.Suspicious -> "Suspicious"
    MemoryMethodSummary.Observation -> "Observation"
}
