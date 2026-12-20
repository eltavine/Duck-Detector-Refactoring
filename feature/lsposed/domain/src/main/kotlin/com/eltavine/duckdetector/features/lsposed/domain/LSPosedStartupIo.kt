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

package com.eltavine.duckdetector.features.lsposed.domain

data class StartupIoCounters(val syscr: Long, val syscw: Long)

data class StartupIoPair(val ordinary: StartupIoCounters, val isolated: StartupIoCounters) {
    val readDelta: Long get() = ordinary.syscr - isolated.syscr
    val writeDelta: Long get() = ordinary.syscw - isolated.syscw
}

enum class StartupIoState {
    UNSUPPORTED, UNAVAILABLE, INCONCLUSIVE, NO_MATCH, REVIEW,
}

data class LSPosedStartupIo(
    val pairs: List<StartupIoPair> = emptyList(),
    val error: String? = null,
    val supported: Boolean = true,
    val reference: StartupIoReference? = null,
) {
    private val complete = error == null && pairs.size == PAIR_COUNT &&
        pairs.all { it.ordinary.valid() && it.isolated.valid() }

    // Three fresh pairs give a median unaffected by one extreme reading.
    val medianWriteDelta: Long? = if (supported && complete) pairs.map { it.writeDelta }.sorted()[PAIR_COUNT / 2] else null
    val comparison: StartupIoComparison? = if (supported && complete) reference?.compare(pairs) else null

    val state: StartupIoState = when {
        !supported -> StartupIoState.UNSUPPORTED
        !complete -> StartupIoState.UNAVAILABLE
        reference == null -> StartupIoState.INCONCLUSIVE
        else -> comparison?.state ?: StartupIoState.UNAVAILABLE
    }

    val coverageLimited: Boolean
        get() = state == StartupIoState.UNAVAILABLE || state == StartupIoState.INCONCLUSIVE

    companion object {
        const val PAIR_COUNT = 3
    }
}

private fun StartupIoCounters.valid() = syscr > 0 && syscw > 0
