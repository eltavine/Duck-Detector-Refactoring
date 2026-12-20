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

package com.eltavine.duckdetector.features.lsposed.data.startup

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import com.eltavine.duckdetector.capability.helperprocess.data.startup.StartupIoCollector
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStartupIo
import com.eltavine.duckdetector.features.lsposed.domain.StartupIoCounters
import com.eltavine.duckdetector.features.lsposed.domain.StartupIoPair

class StartupIoProbe(private val context: Context) {
    suspend fun collect(): LSPosedStartupIo {
        val batch = StartupIoCollector(context).collect()
        val reference = if (batch.supported && batch.error == null) {
            startupIoReference(
                Build.FINGERPRINT, batch.kernel, context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
            )
        } else null
        return LSPosedStartupIo(
            pairs = batch.pairs.map {
                StartupIoPair(
                    StartupIoCounters(it.ordinary.syscr, it.ordinary.syscw),
                    StartupIoCounters(it.isolated.syscr, it.isolated.syscw),
                )
            },
            error = batch.error,
            supported = batch.supported,
            reference = reference,
        )
    }
}
