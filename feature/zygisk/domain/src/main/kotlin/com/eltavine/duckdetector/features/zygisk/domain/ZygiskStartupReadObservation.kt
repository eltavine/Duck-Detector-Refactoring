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

import kotlin.math.abs

enum class ZygiskStartupReadState(val label: String) {
    NOT_COLLECTED("Not collected"),
    UNSUPPORTED("Unsupported"),
    UNAVAILABLE("Unavailable"),
    INCONCLUSIVE("Inconclusive"),
    CLEAN("Clean"),
    DETECTED("Elevated startup reads"),
}

data class StartupReadSample(
    val syscr: Long,
    val rchar: Long,
    val pid: Int,
) {
    val valid: Boolean
        get() = syscr in 1..MAX_EXACT && rchar in 1..MAX_EXACT && pid > 1

    private companion object {
        const val MAX_EXACT = 1L shl 48
    }
}

data class ZygiskStartupReadObservation(
    val state: ZygiskStartupReadState = ZygiskStartupReadState.NOT_COLLECTED,
    val plainSamples: List<StartupReadSample> = emptyList(),
    val appZygoteSamples: List<StartupReadSample> = emptyList(),
    val deltaSyscr: Long = 0L,
    val deltaRchar: Long = 0L,
    val syscrRatio: Double = 0.0,
    val detail: String = "",
) {
    val detected: Boolean
        get() = state == ZygiskStartupReadState.DETECTED

    val reducedCoverage: Boolean
        get() = state == ZygiskStartupReadState.UNAVAILABLE || state == ZygiskStartupReadState.INCONCLUSIVE

    companion object {
        const val MIN_DELTA_SYSCR: Long = 600L
        const val MIN_SYSCR_RATIO: Double = 8.0

        fun evaluate(
            plain: List<StartupReadSample>,
            appZygote: List<StartupReadSample>,
        ): ZygiskStartupReadObservation {
            if (plain.size < 2 || appZygote.size < 2) {
                return ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.UNAVAILABLE,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    detail = "Could not collect paired plain and app_zygote isolated startup read samples " +
                        "(plain=${plain.size}/2, app_zygote=${appZygote.size}/2).",
                )
            }
            if (plain.any { !it.valid } || appZygote.any { !it.valid }) {
                return ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.INCONCLUSIVE,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    detail = "One or more isolated startup read samples had invalid counters or PIDs.",
                )
            }
            val allPids = (plain + appZygote).map { it.pid }.toSet()
            if (allPids.size != plain.size + appZygote.size) {
                return ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.INCONCLUSIVE,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    detail = "Isolated helper process was reused across startup samples; measurement discarded.",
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
            val metrics = "plain_iso syscr=${plain.joinToString("/") { it.syscr.toString() }} " +
                "(rchar=${plain.joinToString("/") { it.rchar.toString() }}); " +
                "app_zygote_iso syscr=${appZygote.joinToString("/") { it.syscr.toString() }} " +
                "(rchar=${appZygote.joinToString("/") { it.rchar.toString() }}); " +
                "dSyscr=$deltaSyscr, ratio=${"%.1f".format(ratio)}x, dRchar=$deltaRchar."

            if (!plainStable || !azStable) {
                return ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.INCONCLUSIVE,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    deltaSyscr = deltaSyscr,
                    deltaRchar = deltaRchar,
                    syscrRatio = ratio,
                    detail = "Startup read counts varied too widely across repeated cold starts. $metrics",
                )
            }

            return if (deltaSyscr >= MIN_DELTA_SYSCR && ratio >= MIN_SYSCR_RATIO) {
                ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.DETECTED,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    deltaSyscr = deltaSyscr,
                    deltaRchar = deltaRchar,
                    syscrRatio = ratio,
                    detail = "Plain isolated services forked from main zygote executed far more startup read " +
                        "syscalls than app_zygote isolated controls on the same device, consistent with " +
                        "Zygisk specialization or unload/cleanup I/O inside zygote children. $metrics",
                )
            } else {
                ZygiskStartupReadObservation(
                    state = ZygiskStartupReadState.CLEAN,
                    plainSamples = plain,
                    appZygoteSamples = appZygote,
                    deltaSyscr = deltaSyscr,
                    deltaRchar = deltaRchar,
                    syscrRatio = ratio,
                    detail = "Paired plain and app_zygote isolated startup read counts stayed within expected " +
                        "self-calibrated bounds. $metrics",
                )
            }
        }
    }
}
