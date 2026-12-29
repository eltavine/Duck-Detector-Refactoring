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

package com.eltavine.duckdetector.features.su.domain

enum class SuStage {
    LOADING,
    READY,
    FAILED,
}

enum class SuMethodOutcome {
    CLEAN,
    DETECTED,
    SUPPORT,
}

/** Presentation-neutral identity of a method row; [UNKNOWN] keeps legacy raw labels displayable. */
enum class SuMethodKind {
    DAEMON_SCAN,
    FILE_SCAN,
    NATIVE_SYSCALL,
    NATIVE_LIBRARY,
    UNKNOWN,
}

/** Presentation-neutral meaning of a method summary; [UNKNOWN] keeps legacy raw summaries displayable. */
enum class SuMethodSummaryKind {
    DAEMON_NAMES,
    CLEAN,
    PARTIAL,
    SU_FOUND,
    ROOT_CONTEXT,
    FALLBACK_ABNORMAL,
    FALLBACK_CONTEXT,
    UNAVAILABLE,
    NORMAL,
    LOADED,
    UNKNOWN,
}

/**
 * Structured evidence behind a method detail line. Raw paths, contexts and process lines stay
 * verbatim; only the fixed sentence framing is localized.
 */
sealed interface SuMethodDetail {
    data object None : SuMethodDetail

    data class RawLines(val lines: List<String>) : SuMethodDetail

    data class UnobservedPaths(val unobservableCount: Int, val totalCount: Int) : SuMethodDetail

    data class Native(
        val selfContext: String? = null,
        val nativeAvailable: Boolean = false,
        val checkedProcessCount: Int = 0,
        val deniedProcessCount: Int = 0,
        val suspiciousProcesses: List<String> = emptyList(),
    ) : SuMethodDetail
}

data class SuDaemonFinding(
    val name: String,
    val path: String,
)

data class SuMethodResult(
    val label: String,
    val summary: String,
    val outcome: SuMethodOutcome,
    val detail: String? = null,
    val kind: SuMethodKind = SuMethodKind.UNKNOWN,
    val summaryKind: SuMethodSummaryKind = SuMethodSummaryKind.UNKNOWN,
    val detailFacts: SuMethodDetail = SuMethodDetail.None,
)

enum class SuFailureKind {
    /** [SuReport.errorMessage] is the raw exception message and stays literal technical evidence. */
    MESSAGE,
    /** The scan had no exception message; the fixed text in [SuReport.errorMessage] is only a canonical fallback. */
    SCAN_FAILED,
}

data class SuReport(
    val stage: SuStage,
    val suBinaries: List<String>,
    val daemons: List<SuDaemonFinding>,
    val selfContext: String,
    val selfContextAbnormal: Boolean,
    val suspiciousProcesses: List<String>,
    val nativeAvailable: Boolean,
    val checkedSuPathCount: Int,
    val checkedDaemonPathCount: Int,
    /** Scanned paths this process could not stat, so their absence is not established. */
    val unobservablePathCount: Int = 0,
    val checkedProcessCount: Int,
    val deniedProcessCount: Int,
    val methods: List<SuMethodResult>,
    val errorMessage: String? = null,
    val failureKind: SuFailureKind = SuFailureKind.MESSAGE,
) {
    val hasRootIndicators: Boolean
        get() = suBinaries.isNotEmpty() || daemons.isNotEmpty() || selfContextAbnormal || suspiciousProcesses.isNotEmpty()

    companion object {
        fun loading(): SuReport {
            return SuReport(
                stage = SuStage.LOADING,
                suBinaries = emptyList(),
                daemons = emptyList(),
                selfContext = "",
                selfContextAbnormal = false,
                suspiciousProcesses = emptyList(),
                nativeAvailable = true,
                checkedSuPathCount = 0,
                checkedDaemonPathCount = 0,
                checkedProcessCount = 0,
                deniedProcessCount = 0,
                methods = emptyList(),
            )
        }

        fun failed(message: String): SuReport {
            return SuReport(
                stage = SuStage.FAILED,
                suBinaries = emptyList(),
                daemons = emptyList(),
                selfContext = "",
                selfContextAbnormal = false,
                suspiciousProcesses = emptyList(),
                nativeAvailable = false,
                checkedSuPathCount = 0,
                checkedDaemonPathCount = 0,
                checkedProcessCount = 0,
                deniedProcessCount = 0,
                methods = emptyList(),
                errorMessage = message,
            )
        }

        /**
         * Keeps the fixed English text in canonical reports while letting presentation localize the
         * message-less failure. Raw exception messages must continue to use [failed].
         */
        fun scanFailed(): SuReport = failed("SU scan failed.").copy(failureKind = SuFailureKind.SCAN_FAILED)
    }
}
