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

package com.eltavine.duckdetector.features.lsposed.data.probes

import android.content.Context
import android.os.Build
import android.os.IBinder
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import com.eltavine.duckdetector.core.platform.HiddenServiceManager
import com.eltavine.duckdetector.core.platform.BoundedBinderCall
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import java.io.File
import java.io.RandomAccessFile

internal data class LegacyBinderObservation(
    val summary: String,
    val detail: String,
    val outcome: LSPosedMethodOutcome = LSPosedMethodOutcome.SUPPORT,
    val signals: List<LSPosedSignal> = emptyList(),
    val coverageLimited: Boolean = false,
)

/** A deliberately non-mutating subset of FindTransactions. Action 0 is unhandled in the
 * inspected LSPosed-Irena and Sui switches; never send GET_BINDER repeatedly or call unknown protocols. */
internal enum class LegacyBinderTarget(val cutoff: Double) {
    LSPOSED(1.4),
    SUI(1.7),
    SR(1.4),
    PUMPCIN(1.4);

    fun exceeds(ratio: Double): Boolean? =
        if (ratio.isFinite() && ratio > 0.0) ratio > cutoff else null
}

internal object LegacyBinderTimingProbe {
    fun run(): LegacyBinderObservation = NativeTestBinderTransactionProbe.run()
}
