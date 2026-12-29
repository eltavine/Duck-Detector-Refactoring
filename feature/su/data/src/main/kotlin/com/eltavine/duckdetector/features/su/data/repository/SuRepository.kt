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

package com.eltavine.duckdetector.features.su.data.repository

import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.core.platform.PathState
import com.eltavine.duckdetector.core.platform.PathStat
import com.eltavine.duckdetector.features.su.data.native.SuNativeBridge
import com.eltavine.duckdetector.features.su.domain.SuDaemonFinding
import com.eltavine.duckdetector.features.su.domain.SuMethodDetail
import com.eltavine.duckdetector.features.su.domain.SuMethodKind
import com.eltavine.duckdetector.features.su.domain.SuMethodOutcome
import com.eltavine.duckdetector.features.su.domain.SuMethodResult
import com.eltavine.duckdetector.features.su.domain.SuMethodSummaryKind
import com.eltavine.duckdetector.features.su.domain.SuReport
import com.eltavine.duckdetector.features.su.domain.SuStage
import java.io.File
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class SuRepository internal constructor(
    private val nativeBridge: SuNativeBridge,
    private val pathState: (String) -> PathState,
) : DetectorScanner<SuReport> {

    constructor(nativeBridge: SuNativeBridge = SuNativeBridge()) : this(nativeBridge, PathStat::of)

    override suspend fun scan(): SuReport = withContext(Dispatchers.IO) {
        runCatching { scanInternal() }
            .getOrElse { throwable ->
                throwable.message?.let(SuReport::failed) ?: SuReport.scanFailed()
            }
    }

    internal fun scanInternal(): SuReport {
        val foundSuBinaries = linkedSetOf<String>()
        val foundDaemons = linkedMapOf<String, String>()

        // Root solutions keep their files under /data/adb, which they create 0700 root and which is
        // labelled adb_data_file (system/sepolicy file_contexts); no app may search it, so a denied
        // stat there is not an absent file.
        val suStates = SU_PATHS.associateWith(pathState)
        suStates.filterValues { it == PathState.PRESENT }.keys.forEach { foundSuBinaries += it }
        val daemonStates = DAEMON_PATHS.mapValues { (path, _) -> pathState(path) }
        daemonStates.filterValues { it == PathState.PRESENT }.keys.forEach { path ->
            foundDaemons[path] = DAEMON_PATHS.getValue(path)
        }
        val unobservableSuPaths = suStates.values.count { it == PathState.NOT_OBSERVABLE }
        val unobservableDaemonPaths = daemonStates.values.count { it == PathState.NOT_OBSERVABLE }

        val pathEnv = System.getenv("PATH")
        pathEnv?.split(File.pathSeparator)
            ?.filter { it.isNotBlank() }
            ?.forEach { pathDir ->
                val suFile = File(pathDir, "su")
                if (suFile.exists()) {
                    foundSuBinaries += suFile.absolutePath
                }
            }

        checkSuExecutable()?.let { path ->
            foundSuBinaries += path
        }

        val nativeSnapshot = nativeBridge.collectSnapshot()
        val selfContext = nativeSnapshot.selfContext.ifBlank { readSelfContextFallback() }
        val selfContextAbnormal = nativeSnapshot.selfContextAbnormal ||
                isAbnormalContext(selfContext)

        val methods = buildMethods(
            foundSuBinaries = foundSuBinaries.toList(),
            foundDaemons = foundDaemons,
            unobservableSuPaths = unobservableSuPaths,
            unobservableDaemonPaths = unobservableDaemonPaths,
            selfContext = selfContext,
            selfContextAbnormal = selfContextAbnormal,
            suspiciousProcesses = nativeSnapshot.suspiciousProcesses,
            nativeAvailable = nativeSnapshot.available,
            checkedProcessCount = nativeSnapshot.checkedProcesses,
            deniedProcessCount = nativeSnapshot.deniedProcesses,
        )

        return SuReport(
            stage = SuStage.READY,
            suBinaries = foundSuBinaries.toList(),
            daemons = foundDaemons.map { (path, name) ->
                SuDaemonFinding(name = name, path = path)
            },
            selfContext = selfContext,
            selfContextAbnormal = selfContextAbnormal,
            suspiciousProcesses = nativeSnapshot.suspiciousProcesses,
            nativeAvailable = nativeSnapshot.available,
            checkedSuPathCount = SU_PATHS.size - unobservableSuPaths,
            checkedDaemonPathCount = DAEMON_PATHS.size - unobservableDaemonPaths,
            unobservablePathCount = unobservableSuPaths + unobservableDaemonPaths,
            checkedProcessCount = nativeSnapshot.checkedProcesses,
            deniedProcessCount = nativeSnapshot.deniedProcesses,
            methods = methods,
        )
    }

    private fun buildMethods(
        foundSuBinaries: List<String>,
        foundDaemons: Map<String, String>,
        unobservableSuPaths: Int,
        unobservableDaemonPaths: Int,
        selfContext: String,
        selfContextAbnormal: Boolean,
        suspiciousProcesses: List<String>,
        nativeAvailable: Boolean,
        checkedProcessCount: Int,
        deniedProcessCount: Int,
    ): List<SuMethodResult> {
        val nativeDetected = selfContextAbnormal || suspiciousProcesses.isNotEmpty()
        val nativeDetail = buildString {
            if (selfContext.isNotBlank()) {
                appendLine("Self: $selfContext")
            }
            if (nativeAvailable) {
                appendLine("Checked: $checkedProcessCount")
                appendLine("Denied: $deniedProcessCount")
                appendLine("Denied reads are supporting visibility evidence only.")
            }
            suspiciousProcesses.forEach { process ->
                appendLine(process)
            }
        }.trim().ifBlank { null }
        val daemonSummaryKind = when {
            foundDaemons.isNotEmpty() -> SuMethodSummaryKind.DAEMON_NAMES
            unobservableDaemonPaths > 0 -> SuMethodSummaryKind.PARTIAL
            else -> SuMethodSummaryKind.CLEAN
        }
        val fileSummaryKind = when {
            foundSuBinaries.isNotEmpty() -> SuMethodSummaryKind.SU_FOUND
            unobservableSuPaths > 0 -> SuMethodSummaryKind.PARTIAL
            else -> SuMethodSummaryKind.CLEAN
        }
        val nativeSummaryKind = when {
            nativeDetected && nativeAvailable -> SuMethodSummaryKind.ROOT_CONTEXT
            nativeDetected -> SuMethodSummaryKind.FALLBACK_ABNORMAL
            !nativeAvailable && selfContext.isNotBlank() -> SuMethodSummaryKind.FALLBACK_CONTEXT
            !nativeAvailable -> SuMethodSummaryKind.UNAVAILABLE
            else -> SuMethodSummaryKind.NORMAL
        }
        val librarySummaryKind = if (nativeAvailable) {
            SuMethodSummaryKind.LOADED
        } else {
            SuMethodSummaryKind.UNAVAILABLE
        }

        return listOf(
            SuMethodResult(
                label = "daemonScan",
                summary = when (daemonSummaryKind) {
                    SuMethodSummaryKind.DAEMON_NAMES -> foundDaemons.values.toSet().joinToString("/")
                    SuMethodSummaryKind.PARTIAL -> "Partial"
                    else -> "Clean"
                },
                outcome = when (daemonSummaryKind) {
                    SuMethodSummaryKind.DAEMON_NAMES -> SuMethodOutcome.DETECTED
                    SuMethodSummaryKind.PARTIAL -> SuMethodOutcome.SUPPORT
                    else -> SuMethodOutcome.CLEAN
                },
                detail = foundDaemons.keys.takeIf { it.isNotEmpty() }?.joinToString()
                    ?: unobservedDetail(unobservableDaemonPaths, DAEMON_PATHS.size),
                kind = SuMethodKind.DAEMON_SCAN,
                summaryKind = daemonSummaryKind,
                detailFacts = when {
                    foundDaemons.isNotEmpty() -> SuMethodDetail.RawLines(foundDaemons.keys.toList())
                    unobservableDaemonPaths > 0 ->
                        SuMethodDetail.UnobservedPaths(unobservableDaemonPaths, DAEMON_PATHS.size)
                    else -> SuMethodDetail.None
                },
            ),
            SuMethodResult(
                label = "fileScan",
                summary = when (fileSummaryKind) {
                    SuMethodSummaryKind.SU_FOUND -> "SU found"
                    SuMethodSummaryKind.PARTIAL -> "Partial"
                    else -> "Clean"
                },
                outcome = when (fileSummaryKind) {
                    SuMethodSummaryKind.SU_FOUND -> SuMethodOutcome.DETECTED
                    SuMethodSummaryKind.PARTIAL -> SuMethodOutcome.SUPPORT
                    else -> SuMethodOutcome.CLEAN
                },
                detail = foundSuBinaries.takeIf { it.isNotEmpty() }?.joinToString()
                    ?: unobservedDetail(unobservableSuPaths, SU_PATHS.size),
                kind = SuMethodKind.FILE_SCAN,
                summaryKind = fileSummaryKind,
                detailFacts = when {
                    foundSuBinaries.isNotEmpty() -> SuMethodDetail.RawLines(foundSuBinaries)
                    unobservableSuPaths > 0 ->
                        SuMethodDetail.UnobservedPaths(unobservableSuPaths, SU_PATHS.size)
                    else -> SuMethodDetail.None
                },
            ),
            SuMethodResult(
                label = "nativeSyscall",
                summary = when (nativeSummaryKind) {
                    SuMethodSummaryKind.ROOT_CONTEXT -> "Root context"
                    SuMethodSummaryKind.FALLBACK_ABNORMAL -> "Fallback abnormal"
                    SuMethodSummaryKind.FALLBACK_CONTEXT -> "Fallback context"
                    SuMethodSummaryKind.UNAVAILABLE -> "Unavailable"
                    else -> "Normal"
                },
                outcome = when (nativeSummaryKind) {
                    SuMethodSummaryKind.ROOT_CONTEXT,
                    SuMethodSummaryKind.FALLBACK_ABNORMAL -> SuMethodOutcome.DETECTED
                    SuMethodSummaryKind.FALLBACK_CONTEXT,
                    SuMethodSummaryKind.UNAVAILABLE -> SuMethodOutcome.SUPPORT
                    else -> SuMethodOutcome.CLEAN
                },
                detail = nativeDetail,
                kind = SuMethodKind.NATIVE_SYSCALL,
                summaryKind = nativeSummaryKind,
                detailFacts = SuMethodDetail.Native(
                    selfContext = selfContext.ifBlank { null },
                    nativeAvailable = nativeAvailable,
                    checkedProcessCount = checkedProcessCount,
                    deniedProcessCount = deniedProcessCount,
                    suspiciousProcesses = suspiciousProcesses,
                ),
            ),
            SuMethodResult(
                label = "nativeLibrary",
                summary = if (librarySummaryKind == SuMethodSummaryKind.LOADED) "Loaded" else "Unavailable",
                outcome = if (librarySummaryKind == SuMethodSummaryKind.LOADED) {
                    SuMethodOutcome.CLEAN
                } else {
                    SuMethodOutcome.SUPPORT
                },
                kind = SuMethodKind.NATIVE_LIBRARY,
                summaryKind = librarySummaryKind,
            ),
        )
    }

    private fun unobservedDetail(unobservable: Int, total: Int): String? =
        if (unobservable > 0) "$unobservable of $total paths could not be checked from this app." else null

    private fun checkSuExecutable(): String? {
        var process: Process? = null
        return try {
            process = ProcessBuilder("which", "su")
                .redirectErrorStream(true)
                .start()
            val output = process.inputStream.bufferedReader().use { it.readText().trim() }
            val completed = process.waitFor(PROCESS_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            if (!completed) {
                process.destroyForcibly()
                null
            } else if (process.exitValue() == 0 && output.isNotBlank()) {
                output.lineSequence().firstOrNull()?.trim()?.takeIf { it.isNotEmpty() }
                    ?: "su (executable in PATH)"
            } else {
                null
            }
        } catch (_: Exception) {
            null
        } finally {
            process?.destroy()
        }
    }

    private fun readSelfContextFallback(): String {
        return try {
            val file = File(PROC_ATTR_PATH)
            if (file.exists() && file.canRead()) {
                file.readText().trim().replace("\u0000", "")
            } else {
                ""
            }
        } catch (_: Exception) {
            ""
        }
    }

    private fun isAbnormalContext(context: String): Boolean {
        if (context.isBlank()) {
            return false
        }
        val lower = context.lowercase()
        if (SUSPICIOUS_CONTEXT_TOKENS.any { token -> lower.contains(token) }) {
            return true
        }
        return NORMAL_CONTEXT_TOKENS.none { token -> lower.contains(token) }
    }

    companion object {
        private const val PROCESS_TIMEOUT_SECONDS = 5L
        private const val PROC_ATTR_PATH = "/proc/self/attr/current"

        private val SU_PATHS = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/system/su",
            "/system/bin/.ext/.su",
            "/system/usr/we-need-root/su-backup",
            "/system/xbin/mu",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/data/local/su",
            "/su/bin/su",
            "/magisk/.core/bin/su",
            "/apex/com.android.runtime/bin/su",
            "/system/bin/failsafe/su",
            "/system/sd/xbin/su",
            "/data/adb/su",
            "/data/adb/ksu/bin/su",
            "/data/adb/ap/bin/su",
            "/data/adb/magisk/su",
            "/data/adb/magisk/.magisk/su",
        )

        private val DAEMON_PATHS = linkedMapOf(
            "/data/adb/ksud" to "KernelSU",
            "/data/adb/ksu/ksud" to "KernelSU",
            "/data/adb/magiskd" to "Magisk",
            "/data/adb/magisk/magiskd" to "Magisk",
            "/data/adb/apd" to "APatch",
            "/data/adb/ap/apd" to "APatch",
        )

        private val SUSPICIOUS_CONTEXT_TOKENS = listOf(
            "magisk",
            "apatch",
            "kernelsu",
            ":su:",
            "permissive",
            "unconfined",
        )

        private val NORMAL_CONTEXT_TOKENS = listOf(
            "untrusted_app",
            "platform_app",
            "system_app",
            "priv_app",
        )
    }
}
