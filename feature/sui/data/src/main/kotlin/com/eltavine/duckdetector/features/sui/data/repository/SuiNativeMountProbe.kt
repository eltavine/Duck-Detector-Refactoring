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
import android.os.Process
import com.eltavine.duckdetector.capability.helperprocess.data.zygotenext.ZygoteNextProbeManager
import com.eltavine.duckdetector.capability.helperprocess.data.zygotenext.ZygoteNextProbeState
import com.eltavine.duckdetector.capability.helperprocess.data.zygotenext.ZygoteNextProbeResult
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState

internal object SuiNativeMountProbe {
    private const val LABEL = "Native isolated Sui mounts"

    suspend fun collect(context: Context): SuiSignal {
        val result = ZygoteNextProbeManager(context).collect()
        return describe(result, Process.myUid())
    }

    internal fun describe(
        result: ZygoteNextProbeResult,
        callerUid: Int,
    ): SuiSignal {
        val snapshot = result.suiMountSnapshot
        return when {
            result.state == ZygoteNextProbeState.UNSUPPORTED ->
                SuiSignal(LABEL, result.errorDetail, SuiSignalState.UNSUPPORTED)
            snapshot == null ->
                SuiSignal(LABEL, result.errorDetail.ifBlank { "Native Sui-specific scan not available" }, SuiSignalState.UNAVAILABLE)
            snapshot.uid == callerUid || snapshot.uid % 100000 !in 99000..99999 ->
                SuiSignal(LABEL, "Unexpected isolated UID: ${snapshot.uid}", SuiSignalState.UNAVAILABLE)
            else -> {
                val matches = snapshot.lines.filter(SuiRules::isSpecificMount)
                val detail = "uid=${snapshot.uid}, complete=${snapshot.complete}, genericState=${result.state}" +
                    if (result.isolatedProcess.available) {
                        ", namespace=${result.isolatedProcess.mountNamespaceInode}, mounts=${result.isolatedProcess.mountCount}"
                    } else ""
                SuiSignal(
                    LABEL,
                    buildString {
                        append(detail)
                        if (matches.isNotEmpty()) append("\n" + matches.take(8).joinToString("\n"))
                    },
                    when {
                        matches.isNotEmpty() -> SuiSignalState.ARTIFACT
                        !snapshot.complete -> SuiSignalState.UNAVAILABLE
                        else -> SuiSignalState.NOT_OBSERVED
                    },
                )
            }
        }
    }
}
