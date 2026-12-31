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

package com.eltavine.duckdetector.features.zygisk.domain

enum class ZygiskStartupReadState(val label: String) {
    NOT_COLLECTED("Not collected"),
    UNSUPPORTED("Unsupported"),
    UNAVAILABLE("Unavailable"),
    INCONCLUSIVE("Inconclusive"),
    CLEAN("Clean"),
    DETECTED("Elevated startup reads"),
}

enum class ZygiskStartupReadTrigger {
    NONE,
    ISOLATED_VS_APP_ZYGOTE,
    ORDINARY_VS_ISOLATED_EARLY,
}

data class StartupReadSample(
    val syscr: Long,
    val rchar: Long,
    val pid: Int,
    val earlySyscr: Long = -1L,
    val earlyRchar: Long = -1L,
    val procfs: ProcfsTimingSample = ProcfsTimingSample.Unavailable(),
) {
    val valid: Boolean
        get() = syscr in 1..MAX_EXACT && rchar in 1..MAX_EXACT && pid > 1

    val hasEarlyIo: Boolean
        get() = earlySyscr in 1..MAX_EXACT && earlyRchar in 1..MAX_EXACT

    val earlyReadResidual: Long
        get() = if (hasEarlyIo) earlyRchar - 8L * earlySyscr else Long.MIN_VALUE

    private companion object {
        const val MAX_EXACT = 1L shl 48
    }
}

data class ZygiskStartupReadObservation(
    val state: ZygiskStartupReadState = ZygiskStartupReadState.NOT_COLLECTED,
    val trigger: ZygiskStartupReadTrigger = ZygiskStartupReadTrigger.NONE,
    val plainSamples: List<StartupReadSample> = emptyList(),
    val appZygoteSamples: List<StartupReadSample> = emptyList(),
    val ordinarySamples: List<StartupReadSample> = emptyList(),
    val deltaSyscr: Long = 0L,
    val deltaRchar: Long = 0L,
    val syscrRatio: Double = 0.0,
    val earlyDeltaSyscr: Long = 0L,
    val earlyDeltaReadRes: Long = 0L,
    val detail: String = "",
) {
    val detected: Boolean
        get() = state == ZygiskStartupReadState.DETECTED

    val strongDetected: Boolean
        get() = detected && trigger == ZygiskStartupReadTrigger.ISOLATED_VS_APP_ZYGOTE

    val warningDetected: Boolean
        get() = detected && trigger == ZygiskStartupReadTrigger.ORDINARY_VS_ISOLATED_EARLY

    val reducedCoverage: Boolean
        get() = state == ZygiskStartupReadState.UNAVAILABLE || state == ZygiskStartupReadState.INCONCLUSIVE

    companion object {
        const val MIN_DELTA_SYSCR: Long = 600L
        const val MIN_SYSCR_RATIO: Double = 8.0
        const val MIN_EARLY_DELTA_READ_RES: Long = 384L
        const val MIN_EARLY_SYSCR_EXCESS_SUM: Long = 8L
        const val MAX_EARLY_RESIDUAL_SPREAD: Long = 256L

        fun evaluate(
            plain: List<StartupReadSample>,
            appZygote: List<StartupReadSample>,
            ordinary: List<StartupReadSample> = emptyList(),
            requireOrdinary: Boolean = false,
        ): ZygiskStartupReadObservation {
            val checkEarly = requireOrdinary || ordinary.isNotEmpty()
            if (plain.size < 2 || appZygote.size < 2 || (checkEarly && ordinary.size < 2)) {
                val ordPart = if (checkEarly) ", ordinary=${ordinary.size}/2" else ""
                return ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.UNAVAILABLE,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    ordinarySamples = ordinary,
                    detail = "Could not collect paired startup read samples " +
                        "(plain=${plain.size}/2, app_zygote=${appZygote.size}/2$ordPart).",
                )
            }
            val combined = plain + appZygote + ordinary
            if (combined.any { !it.valid }) {
                return ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.INCONCLUSIVE,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    ordinarySamples = ordinary,
                    detail = "One or more startup read samples had invalid counters or PIDs.",
                )
            }
            if (combined.map { it.pid }.toSet().size != combined.size) {
                return ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.INCONCLUSIVE,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    ordinarySamples = ordinary,
                    detail = "Helper process was reused across startup samples; measurement discarded.",
                )
            }

            val plainMin = plain.minOf { it.syscr }
            val plainSpread = plain.maxOf { it.syscr } - plainMin
            val azMax = appZygote.maxOf { it.syscr }
            val azSpread = azMax - appZygote.minOf { it.syscr }
            val deltaSyscr = plainMin - azMax
            val deltaRchar = plain.minOf { it.rchar } - appZygote.maxOf { it.rchar }
            val ratio = plainMin.toDouble() / azMax.coerceAtLeast(1L).toDouble()

            val plainStable = plainSpread <= maxOf(50L, plainMin / 5L)
            val azStable = azSpread <= maxOf(30L, azMax / 2L)
            val isoMetrics = "plain_iso syscr=${plain.joinToString("/") { it.syscr.toString() }} " +
                "(rchar=${plain.joinToString("/") { it.rchar.toString() }}); " +
                "app_zygote_iso syscr=${appZygote.joinToString("/") { it.syscr.toString() }} " +
                "(rchar=${appZygote.joinToString("/") { it.rchar.toString() }}); " +
                "dSyscr=$deltaSyscr, ratio=${"%.1f".format(ratio)}x, dRchar=$deltaRchar"

            if (!plainStable || !azStable) {
                return ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.INCONCLUSIVE,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    ordinarySamples = ordinary,
                    deltaSyscr = deltaSyscr,
                    deltaRchar = deltaRchar,
                    syscrRatio = ratio,
                    detail = "Startup read counts varied too widely across repeated cold starts. $isoMetrics.",
                )
            }

            if (deltaSyscr >= MIN_DELTA_SYSCR && ratio >= MIN_SYSCR_RATIO) {
                return ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.DETECTED,
                    trigger = ZygiskStartupReadTrigger.ISOLATED_VS_APP_ZYGOTE,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    ordinarySamples = ordinary,
                    deltaSyscr = deltaSyscr,
                    deltaRchar = deltaRchar,
                    syscrRatio = ratio,
                    detail = "Plain isolated services forked from main zygote executed far more startup read " +
                        "syscalls than app_zygote isolated controls on the same device, consistent with " +
                        "Zygisk specialization or unload/cleanup I/O inside zygote children. $isoMetrics.",
                )
            }

            if (!checkEarly) {
                return ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.CLEAN,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    deltaSyscr = deltaSyscr,
                    deltaRchar = deltaRchar,
                    syscrRatio = ratio,
                    detail = "Paired plain and app_zygote isolated startup read counts stayed within expected " +
                        "self-calibrated bounds. $isoMetrics.",
                )
            }

            val plainWindow = plain.take(2)
            val ordWindow = ordinary.take(2)
            if (plainWindow.any { !it.hasEarlyIo } || ordWindow.any { !it.hasEarlyIo }) {
                return ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.INCONCLUSIVE,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    ordinarySamples = ordinary,
                    deltaSyscr = deltaSyscr,
                    deltaRchar = deltaRchar,
                    syscrRatio = ratio,
                    detail = "Pre-AppComponentFactory startup I/O snapshot was unavailable in one or more helper processes. $isoMetrics.",
                )
            }

            val plainEarlySpread = plainWindow.maxOf { it.earlyReadResidual } - plainWindow.minOf { it.earlyReadResidual }
            val ordEarlySpread = ordWindow.maxOf { it.earlyReadResidual } - ordWindow.minOf { it.earlyReadResidual }
            val earlyDeltaReadRes = ordWindow.minOf { it.earlyReadResidual } - plainWindow.maxOf { it.earlyReadResidual }
            val earlySyscrExcessSum = ordWindow.sumOf { it.earlySyscr } - plainWindow.sumOf { it.earlySyscr }
            val earlyDeltaSyscr = earlySyscrExcessSum / 2L

            val earlyMetrics = "early_T0 ord syscr=${ordWindow.joinToString("/") { it.earlySyscr.toString() }} " +
                "(rRes=${ordWindow.joinToString("/") { it.earlyReadResidual.toString() }}), " +
                "plain_iso syscr=${plainWindow.joinToString("/") { it.earlySyscr.toString() }} " +
                "(rRes=${plainWindow.joinToString("/") { it.earlyReadResidual.toString() }}), " +
                "earlyDSyscr=$earlyDeltaSyscr, earlyDReadRes=${earlyDeltaReadRes}B"

            if (plainEarlySpread > MAX_EARLY_RESIDUAL_SPREAD || ordEarlySpread > MAX_EARLY_RESIDUAL_SPREAD) {
                return ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.INCONCLUSIVE,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    ordinarySamples = ordinary,
                    deltaSyscr = deltaSyscr,
                    deltaRchar = deltaRchar,
                    syscrRatio = ratio,
                    earlyDeltaSyscr = earlyDeltaSyscr,
                    earlyDeltaReadRes = earlyDeltaReadRes,
                    detail = "Pre-AppComponentFactory read residuals varied across cold starts. $isoMetrics; $earlyMetrics.",
                )
            }

            return if (earlyDeltaReadRes >= MIN_EARLY_DELTA_READ_RES &&
                earlySyscrExcessSum >= MIN_EARLY_SYSCR_EXCESS_SUM
            ) {
                ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.DETECTED,
                    trigger = ZygiskStartupReadTrigger.ORDINARY_VS_ISOLATED_EARLY,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    ordinarySamples = ordinary,
                    deltaSyscr = deltaSyscr,
                    deltaRchar = deltaRchar,
                    syscrRatio = ratio,
                    earlyDeltaSyscr = earlyDeltaSyscr,
                    earlyDeltaReadRes = earlyDeltaReadRes,
                    detail = "Ordinary helper processes executed reproducible pre-AppComponentFactory read I/O " +
                        "absent from paired plain isolated starts on the same device, consistent with " +
                        "non-isolated Zygisk specialization IPC. $earlyMetrics; $isoMetrics.",
                )
            } else {
                ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.CLEAN,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    ordinarySamples = ordinary,
                    deltaSyscr = deltaSyscr,
                    deltaRchar = deltaRchar,
                    syscrRatio = ratio,
                    earlyDeltaSyscr = earlyDeltaSyscr,
                    earlyDeltaReadRes = earlyDeltaReadRes,
                    detail = "Paired isolated and pre-AppComponentFactory ordinary startup read counts stayed " +
                        "within expected self-calibrated bounds. $isoMetrics; $earlyMetrics.",
                )
            }
        }
    }
}
