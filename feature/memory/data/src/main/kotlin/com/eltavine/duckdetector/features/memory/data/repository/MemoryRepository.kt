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
import com.eltavine.duckdetector.features.memory.data.native.MemoryNativeBridge
import com.eltavine.duckdetector.features.memory.data.native.MemoryNativeFinding
import com.eltavine.duckdetector.features.memory.data.native.MemoryNativeSnapshot
import com.eltavine.duckdetector.features.memory.data.probes.MemoryExecutableMapsAuditProbe
import com.eltavine.duckdetector.features.memory.domain.MemoryFailureKind
import com.eltavine.duckdetector.features.memory.domain.MemoryFinding
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSection
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryIntegrityKind
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodResult
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.MemoryStage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class MemoryRepository(
    private val nativeBridge: MemoryNativeBridge = MemoryNativeBridge(),
    private val installDir: String = "",
    private val sdk: Int = 0,
    private val mapsAuditProbe: MemoryExecutableMapsAuditProbe = MemoryExecutableMapsAuditProbe(),
) : DetectorScanner<MemoryReport> {

    override suspend fun scan(): MemoryReport = withContext(Dispatchers.IO) {
        runCatching { scanInternal() }.getOrElse(::scanFailure)
    }

    internal fun scanFailure(throwable: Throwable): MemoryReport {
        val diagnostic = throwable.message
        return if (diagnostic == null) {
            MemoryReport.failed(
                message = GENERIC_SCAN_FAILURE,
                failureKind = MemoryFailureKind.SCAN_FAILED,
            )
        } else {
            // Probe and parser messages are technical evidence and stay verbatim.
            MemoryReport.failed(diagnostic)
        }
    }

    internal fun nativeUnavailableReport(snapshot: MemoryNativeSnapshot): MemoryReport =
        MemoryReport.failed(
            message = snapshot.collection.explain(CANONICAL_NATIVE_UNAVAILABLE),
            failureKind = MemoryFailureKind.NATIVE_SNAPSHOT_UNAVAILABLE,
            failureDetail = snapshot.collection.detail.takeIf { it.isNotBlank() },
        )

    private fun scanInternal(): MemoryReport {
        val snapshot = sanitizeSnapshot(nativeBridge.collectSnapshot(installDir, sdk))
        if (!snapshot.available) {
            return nativeUnavailableReport(snapshot)
        }
        val integrityAudit = mapsAuditProbe.run()

        val findings = snapshot.findings.mapIndexed { index, finding ->
            val section = finding.section.toSection()
            val integrityKind = if (section == MemoryFindingSection.INTEGRITY) {
                when (finding.category.uppercase()) {
                    "INLINE_JUMP" -> MemoryIntegrityKind.CROSS_SEGMENT_JUMP
                    else -> MemoryIntegrityKind.ELF_TEXT_CRC
                }
            } else {
                null
            }
            MemoryFinding(
                id = "memory_$index",
                section = section,
                category = finding.category,
                label = finding.label.ifBlank { finding.category.prettyLabel() },
                detail = finding.detail,
                severity = finding.severity.toSeverity(),
                detailMonospace = finding.detail.shouldUseMonospace(),
                integrityKind = integrityKind,
                copy = finding.copy,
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
            elfTextModified = snapshot.elfTextModified,
            externalViewAvailable = snapshot.externalViewAvailable,
            externalViewModified = snapshot.externalViewModified,
            jumpScanSupported = snapshot.jumpScanSupported,
            jumpScanAvailable = snapshot.jumpScanAvailable,
            crossSegmentJump = snapshot.crossSegmentJump,
            elfTextCheckedCount = snapshot.elfTextCheckedCount,
            elfTextUnverifiedCount = snapshot.elfTextUnverifiedCount,
            crossSegmentJumpCount = snapshot.crossSegmentJumpCount,
            integrityAudit = integrityAudit,
        )
    }

    internal fun buildMethods(snapshot: MemoryNativeSnapshot): List<MemoryMethodResult> =
        buildMemoryMethods(snapshot)

    private fun String.toSection(): MemoryFindingSection {
        return when (uppercase()) {
            "HOOK" -> MemoryFindingSection.HOOK
            "INTEGRITY" -> MemoryFindingSection.INTEGRITY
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
        if (!finding.section.equals("MAPS", ignoreCase = true) ||
            finding.label != SWAPPED_EXEC_LABEL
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
            MemoryFindingSection.INTEGRITY -> 1
            MemoryFindingSection.MAPS -> 2
            MemoryFindingSection.FD -> 3
            MemoryFindingSection.SIGNAL -> 4
            MemoryFindingSection.VDSO -> 5
            MemoryFindingSection.LINKER -> 6
        }
    }

    private companion object {
        private const val GENERIC_SCAN_FAILURE = "Memory scan failed."
        private const val CANONICAL_NATIVE_UNAVAILABLE = "Native memory snapshot was unavailable"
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
