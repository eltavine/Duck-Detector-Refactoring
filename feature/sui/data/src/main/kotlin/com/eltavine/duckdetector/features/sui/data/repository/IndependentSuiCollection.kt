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

import com.eltavine.duckdetector.core.platform.PlatformFailureName
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import kotlin.coroutines.cancellation.CancellationException

/** Failure of a later carrier cannot erase a completed observation. */
internal suspend fun collectIndependent(
    vararg probes: Pair<SuiSignalLabel, suspend () -> List<SuiSignal>>,
): List<SuiSignal> = buildList {
    for ((label, probe) in probes) {
        try {
            addAll(probe())
        } catch (failure: CancellationException) {
            throw failure
        } catch (failure: Exception) {
            add(typedSignal(label, rawDetail(PlatformFailureName.of(failure)), SuiSignalState.UNAVAILABLE))
        } catch (failure: LinkageError) {
            add(typedSignal(label, rawDetail(PlatformFailureName.of(failure)), SuiSignalState.UNAVAILABLE))
        }
    }
}
