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

package com.eltavine.duckdetector.features.lsposed.data.probes.pm

import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerObservation
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerStage
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull

internal class PackageManagerProbeCallbackWaiter(
    private val timeoutMillis: Long,
    private val start: suspend (onResult: (LSPosedPackageManagerObservation) -> Unit) -> Unit,
    private val cleanup: () -> Unit,
    private val timeoutStage: LSPosedPackageManagerStage? = null,
) {
    suspend fun await(): LSPosedPackageManagerObservation {
        val result = CompletableDeferred<LSPosedPackageManagerObservation>()
        return try {
            start { observation -> result.complete(observation) }
            withTimeoutOrNull(timeoutMillis) { result.await() } ?: PackageManagerProbePolicy.timedOut(timeoutStage)
        } finally {
            cleanup()
        }
    }
}
