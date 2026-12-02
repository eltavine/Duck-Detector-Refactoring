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

import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.features.memory.data.native.MemoryFindingCoverage
import com.eltavine.duckdetector.features.memory.data.native.MemoryNativeBridge
import com.eltavine.duckdetector.features.memory.data.native.MemoryNativeFinding
import com.eltavine.duckdetector.features.memory.data.native.MemoryNativeSnapshot
import com.eltavine.duckdetector.features.memory.domain.MemoryFinding
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSection
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryMethod
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodOutcome
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodResult
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.MemoryStage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class MemoryRepository(
    private val nativeBridge: MemoryNativeBridge = MemoryNativeBridge(),
    private val installDir: String = "",
    private val sdk: Int = 0,
) : DetectorScanner<MemoryReport> {

    override suspend fun scan(): MemoryReport = withContext(Dispatchers.IO) {
        runCatching { scanInternal() }
            .getOrElse { throwable ->
                MemoryReport.failed(throwable.message ?: "Memory scan failed.")
            }
    }

    private fun scanInternal(): MemoryReport {
        val snapshot = sanitizeSnapshot(nativeBridge.collectSnapshot(installDir, sdk))
        if (!snapshot.available) {
            return MemoryReport.failed(
                snapshot.collection.explain("Native memory snapshot was unavailable"),
            )
        }

        val findings = snapshot.findings.mapIndexed { index, finding ->
            MemoryFinding(
                id = "memory_$index",
                section = finding.section.toSection(),
                category = finding.category,
                label = finding.label.ifBlank { finding.category.prettyLabel() },
                detail = finding.detail,
                severity = finding.severity.toSeverity(),
                detailMonospace = finding.detail.shouldUseMonospace(),
            )
        }.sortedWith(
            compareBy<MemoryFinding> { severityPriority(it.severity) }
                .thenBy { sectionPriority(it.section) }
                .thenBy { it.label },
        )

        return MemoryReport(
            stage = MemoryStage.READY,
            nativeAvailable = true,
            findings = findings,
            methods = buildMethods(snapshot),
            modifiedFunctionCount = snapshot.modifiedFunctionCount,
            gotPltHook = snapshot.gotPltHook,
            inlineHook = snapshot.inlineHook,
            prologueModified = snapshot.prologueModified,
            trampoline = snapshot.trampoline,
            suspiciousJump = snapshot.suspiciousJump,
            writableExec = snapshot.writableExec,
            anonymousExec = snapshot.anonymousExec,
            systemAnonymousExec = snapshot.systemAnonymousExec,
            systemCopyModified = snapshot.systemCopyModified,
            systemCopyUnverified = snapshot.systemCopyUnverified,
            swappedExec = snapshot.swappedExec,
            sharedDirtyExec = snapshot.sharedDirtyExec,
            deletedSo = snapshot.deletedSo,
            suspiciousMemfd = snapshot.suspiciousMemfd,
            execAshmem = snapshot.execAshmem,
            devZeroExec = snapshot.devZeroExec,
            signalHandler = snapshot.signalHandler,
            fridaSignal = snapshot.fridaSignal,
            anonymousSignal = snapshot.anonymousSignal,
            vdsoRemapped = snapshot.vdsoRemapped,
            vdsoUnusualBase = snapshot.vdsoUnusualBase,
            deletedLibrary = snapshot.deletedLibrary,
            hiddenModule = snapshot.hiddenModule,
            mapsOnlyModule = snapshot.mapsOnlyModule,
        )
    }

    internal fun buildMethods(snapshot: MemoryNativeSnapshot): List<MemoryMethodResult> {
        val legacyMapsDetected = snapshot.findings.any {
            it.label == "Framework JAR mapped inode differs" ||
                it.label == "Executable system mapping inode differs" || it.label == "Executable other mapping inode differs" ||
                it.label == "Own executable text differs" || it.label == "System executable text differs" ||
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
            it.label == "Own executable text unavailable" || it.label == "System executable text unavailable" ||
                it.label == "Legacy Zygisk stack unavailable" ||
                it.label == "Framework JAR backing identity unavailable" ||
                it.label == "Executable system mapping backing unavailable" || it.label == "Executable other mapping backing unavailable" ||
                it.label == "Framework JAR mapped device differs" ||
                it.label == "ART ODEX coverage limited" ||
                it.label == "Executable mapping device differs" || it.label == "Executable mapping coverage limited" ||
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
                it.label == "Observed proc mem access" || it.label == "Continuous thread TracerPid"
        }
        val legacyRuntimeReview = snapshot.findings.any {
            it.label == "Debugger link map mismatch" || it.label == "Child hardware debug registers configured"
        }
        val legacyRuntimeSupport = snapshot.findings.any {
            if (it.coverage != MemoryFindingCoverage.UNSPECIFIED) {
                return@any it.coverage == MemoryFindingCoverage.INCOMPLETE && it.section in setOf("LINKER", "RUNTIME")
            }
            it.label == "NativeBridge state unavailable" ||
                it.label == "Debugger link map unavailable" || it.label == "Child hardware debug unavailable" ||
                it.label == "Soinfo allocator unavailable" || it.label == "Soinfo allocator partial coverage" ||
                it.label == "NativeTest FindUnload unavailable" ||
                it.label == "VM options unavailable" || it.label == "Child hardware SETREGSET unavailable" ||
                it.label == "Continuous AntiDebug unavailable" || it.label == "Continuous AntiDebug coverage incomplete" ||
                it.label == "Continuous self-text unavailable" || it.label == "Continuous build text checksum unavailable" || it.label == "Continuous hardware breakpoint unavailable"
        }
        val legacyRuntimeObserved = snapshot.findings.any { it.label == "Android NativeBridge runtime state" ||
            it.label == "Child hardware debug registers observed" || it.label == "VM options observation" ||
            it.label == "Soinfo allocator order observed" || it.label == "Soinfo allocator order gaps" }
        return listOf(
            MemoryMethodResult(
                method = MemoryMethod.GOT_PLT_RESOLUTION,
                summary = when {
                    snapshot.gotPltHook -> "Mismatch"
                    !snapshot.hookChecksRan -> "Unavailable"
                    else -> "Clean"
                },
                outcome = when {
                    snapshot.gotPltHook -> MemoryMethodOutcome.DETECTED
                    !snapshot.hookChecksRan -> MemoryMethodOutcome.SUPPORT
                    else -> MemoryMethodOutcome.CLEAN
                },
                detail = "Checks whether critical libc and linker symbols still resolve into their expected native modules and whether loaded PT_GNU_RELRO segments were replaced anonymously while stashing their displaced file-backed VMAs.",
            ),
            MemoryMethodResult(
                method = MemoryMethod.ENTRY_PROLOGUE,
                summary = when {
                    snapshot.inlineHook || snapshot.prologueModified -> "Hook-like"
                    snapshot.trampoline -> "Jump entry"
                    !snapshot.hookChecksRan -> "Unavailable"
                    !snapshot.entryChecksSupported -> "Unsupported ABI"
                    else -> "Clean"
                },
                outcome = when {
                    snapshot.inlineHook || snapshot.prologueModified -> MemoryMethodOutcome.DETECTED
                    snapshot.trampoline -> MemoryMethodOutcome.REVIEW
                    !snapshot.hookChecksRan || !snapshot.entryChecksSupported -> MemoryMethodOutcome.SUPPORT
                    else -> MemoryMethodOutcome.CLEAN
                },
                detail = "Looks for branch-heavy entry bytes and trampoline-style handoff patterns at sensitive function starts. The byte patterns are arm64 and x86_64 instructions, so other ABIs report this check as unsupported.",
            ),
            MemoryMethodResult(
                method = MemoryMethod.MAPS_SMAPS,
                summary = when {
                    snapshot.writableExec || snapshot.anonymousExec || snapshot.sharedDirtyExec ||
                            snapshot.systemCopyModified || legacyMapsDetected -> "Anomaly"
                    snapshot.swappedExec || snapshot.systemCopyUnverified -> "Review"
                    legacyMapsSupport -> "Observation / partial coverage"
                    else -> "Clean"
                },
                outcome = when {
                    snapshot.writableExec || snapshot.anonymousExec || snapshot.sharedDirtyExec ||
                            snapshot.systemCopyModified || legacyMapsDetected -> MemoryMethodOutcome.DETECTED
                    snapshot.swappedExec || snapshot.systemCopyUnverified -> MemoryMethodOutcome.REVIEW
                    legacyMapsSupport -> MemoryMethodOutcome.SUPPORT
                    else -> MemoryMethodOutcome.CLEAN
                },
                detail = "Scans non-ART executable mappings for writable or anonymous code, shared-dirty system code and swapped pages, and compares each privately copied page of system code with its file.",
            ),
            MemoryMethodResult(
                method = MemoryMethod.FD_BACKED_CODE,
                summary = when {
                    snapshot.deletedSo || snapshot.suspiciousMemfd -> "Suspicious"
                    snapshot.execAshmem || snapshot.devZeroExec -> "Review"
                    else -> "Clean"
                },
                outcome = when {
                    snapshot.deletedSo || snapshot.suspiciousMemfd -> MemoryMethodOutcome.DETECTED
                    snapshot.execAshmem || snapshot.devZeroExec -> MemoryMethodOutcome.REVIEW
                    else -> MemoryMethodOutcome.CLEAN
                },
                detail = "Cross-checks executable mappings and live file descriptors for deleted libraries, memfd loaders, ashmem, and /dev/zero execution.",
            ),
            MemoryMethodResult(
                method = MemoryMethod.SIGNAL_HANDLERS,
                summary = when {
                    snapshot.fridaSignal || snapshot.anonymousSignal -> "Suspicious"
                    snapshot.signalHandler -> "Review"
                    else -> "Clean"
                },
                outcome = when {
                    snapshot.fridaSignal || snapshot.anonymousSignal -> MemoryMethodOutcome.DETECTED
                    snapshot.signalHandler -> MemoryMethodOutcome.REVIEW
                    else -> MemoryMethodOutcome.CLEAN
                },
                detail = "Enumerates SIGTRAP/SIGBUS/SIGSEGV/SIGILL handlers and checks whether they point into anonymous or loader-suspicious memory.",
            ),
            MemoryMethodResult(
                method = MemoryMethod.LOADER_VISIBILITY,
                summary = when {
                    snapshot.hiddenModule || snapshot.deletedLibrary || legacyRuntimeDetected -> "Mismatch"
                    snapshot.mapsOnlyModule || snapshot.vdsoRemapped || snapshot.vdsoUnusualBase || legacyRuntimeReview -> "Review"
                    legacyRuntimeSupport -> "Observation / partial coverage"
                    legacyRuntimeObserved -> "Observation"
                    else -> "Clean"
                },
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
            ),
        )
    }

    private fun String.toSection(): MemoryFindingSection {
        return when (uppercase()) {
            "HOOK" -> MemoryFindingSection.HOOK
            "MAPS" -> MemoryFindingSection.MAPS
            "FD" -> MemoryFindingSection.FD
            "SIGNAL" -> MemoryFindingSection.SIGNAL
            "VDSO" -> MemoryFindingSection.VDSO
            "LINKER" -> MemoryFindingSection.LINKER
            else -> MemoryFindingSection.MAPS
        }
    }

    private fun String.toSeverity(): MemoryFindingSeverity {
        return when (uppercase()) {
            "CRITICAL" -> MemoryFindingSeverity.CRITICAL
            "HIGH" -> MemoryFindingSeverity.HIGH
            "MEDIUM" -> MemoryFindingSeverity.MEDIUM
            else -> MemoryFindingSeverity.LOW
        }
    }

    private fun String.prettyLabel(): String {
        return lowercase().split('_').joinToString(" ") { token ->
            token.replaceFirstChar { it.uppercase() }
        }
    }

    internal fun sanitizeSnapshot(snapshot: MemoryNativeSnapshot): MemoryNativeSnapshot {
        if (!snapshot.available || snapshot.findings.isEmpty()) {
            return snapshot
        }

        val filteredFindings = snapshot.findings.filterNot(::isBenignArtCodeCacheSwapFinding)
        val hasSwappedExecFinding = filteredFindings.any { finding ->
            finding.section.equals("MAPS", ignoreCase = true) &&
                    finding.label == SWAPPED_EXEC_LABEL
        }
        return snapshot.copy(
            swappedExec = hasSwappedExecFinding,
            findings = filteredFindings,
        )
    }

    internal fun isBenignArtCodeCacheSwapFinding(finding: MemoryNativeFinding): Boolean {
        if (!finding.section.equals(
                "MAPS",
                ignoreCase = true
            ) || finding.label != SWAPPED_EXEC_LABEL
        ) {
            return false
        }
        val loweredDetail = finding.detail.lowercase()
        return BENIGN_ART_CODE_CACHE_MARKERS.any(loweredDetail::contains)
    }

    private fun String.shouldUseMonospace(): Boolean {
        return contains("0x") ||
                contains("/data/") ||
                contains("/proc/") ||
                contains(".so") ||
                contains("[vdso]") ||
                contains("memfd:")
    }

    private fun severityPriority(severity: MemoryFindingSeverity): Int {
        return when (severity) {
            MemoryFindingSeverity.CRITICAL -> 0
            MemoryFindingSeverity.HIGH -> 1
            MemoryFindingSeverity.MEDIUM -> 2
            MemoryFindingSeverity.LOW -> 3
        }
    }

    private fun sectionPriority(section: MemoryFindingSection): Int {
        return when (section) {
            MemoryFindingSection.HOOK -> 0
            MemoryFindingSection.MAPS -> 1
            MemoryFindingSection.FD -> 2
            MemoryFindingSection.SIGNAL -> 3
            MemoryFindingSection.VDSO -> 4
            MemoryFindingSection.LINKER -> 5
        }
    }

    private companion object {
        private const val SWAPPED_EXEC_LABEL = "Swapped executable pages"

        private val BENIGN_ART_CODE_CACHE_MARKERS = listOf(
            "dalvik-jit-code-cache",
            "dalvik-data-code-cache",
            "dalvik-zygote-jit-code-cache",
            "dalvik-zygote-data-code-cache",
            "jit-cache",
            "jit-zygote-cache",
            "jit-code-cache",
            "zygote-jit-code-cache",
            "data-code-cache",
            "zygote-data-code-cache",
            "[anon:dalvik-jit-code-cache",
            "[anon:dalvik-data-code-cache",
            "[anon:dalvik-zygote-jit-code-cache",
            "[anon:dalvik-zygote-data-code-cache",
            "[anon_shmem:dalvik-jit-code-cache",
            "[anon_shmem:dalvik-data-code-cache",
            "[anon_shmem:dalvik-zygote-jit-code-cache",
            "[anon_shmem:dalvik-zygote-data-code-cache",
            "/dev/ashmem/jit-cache",
            "/dev/ashmem/jit-zygote-cache",
            "/dev/ashmem/dalvik-jit-code-cache",
            "/dev/ashmem/dalvik-data-code-cache",
            "/dev/ashmem/dalvik-zygote-jit-code-cache",
            "/dev/ashmem/dalvik-zygote-data-code-cache",
            "/memfd:jit-cache",
            "/memfd:/jit-cache",
            "/memfd:jit-zygote-cache",
            "/memfd:/jit-zygote-cache",
        )
    }
}
