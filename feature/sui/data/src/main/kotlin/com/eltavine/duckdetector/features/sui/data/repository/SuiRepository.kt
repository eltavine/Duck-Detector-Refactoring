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

package com.eltavine.duckdetector.features.sui.data.repository

import android.content.Context
import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.core.evidence.FailureName
import com.eltavine.duckdetector.features.sui.domain.SuiReport
import com.eltavine.duckdetector.features.sui.domain.SuiStage
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Collects Sui evidence off the main thread; a probe that throws becomes a FAILED report. */
class SuiRepository(private val context: Context) : DetectorScanner<SuiReport> {

    override suspend fun scan(): SuiReport = withContext(Dispatchers.IO) {
        try {
            collect()
        } catch (cancellation: CancellationException) {
            throw cancellation
        } catch (failure: Exception) {
            SuiReport.failed(FailureName.describe(failure))
        }
    }

    private suspend fun collect(): SuiReport {
        val signals = SuiProbes.collect(context)
        return SuiReport(
            stage = SuiStage.READY,
            signals = signals,
            probed = signals.any {
                it.state != SuiSignalState.UNAVAILABLE &&
                    it.state != SuiSignalState.UNSUPPORTED &&
                    it.state != SuiSignalState.CONTEXT &&
                    it.state != SuiSignalState.DIAGNOSTIC_UNAVAILABLE
            },
        )
    }
}
