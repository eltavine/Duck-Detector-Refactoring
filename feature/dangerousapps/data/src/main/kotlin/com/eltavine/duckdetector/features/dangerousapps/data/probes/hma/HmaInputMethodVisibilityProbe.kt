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

package com.eltavine.duckdetector.features.dangerousapps.data.probes.hma

import android.content.Context
import com.eltavine.duckdetector.core.platform.PlatformFailureName
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBehaviorCheck
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCallOutcome
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaInputMethodFailure
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaInputMethodVisibilityObservation
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaInputMethodVisibilityPolicy
import kotlinx.coroutines.ensureActive
import kotlin.coroutines.coroutineContext
import kotlin.coroutines.cancellation.CancellationException

internal class HmaInputMethodVisibilityProbe(private val platform: HmaInputMethodPlatform) {
    constructor(context: Context) : this(AndroidHmaInputMethodPlatform(context.applicationContext))

    suspend fun run(visibility: DangerousPackageVisibility): HmaBehaviorCheck {
        coroutineContext.ensureActive()
        val observation = if (visibility == DangerousPackageVisibility.FULL) {
            try {
                collect()
            } catch (failure: Exception) {
                failed(failure)
            } catch (failure: LinkageError) {
                failed(failure)
            }
        } else null
        return HmaInputMethodVisibilityPolicy.evaluate(visibility, observation)
    }

    private suspend fun collect(): HmaInputMethodVisibilityObservation {
        val selected = read(platform::selected)
        var observation = HmaInputMethodVisibilityObservation(selected)
        if (selected == null) return observation
        val registered = read(platform::registeredPackages)
        observation = observation.copy(registeredPackages = registered)
        if (selected.packageName !in registered) return observation
        val outcome = read { platform.packageInfo(selected.packageName) }
        observation = observation.copy(packageInfoOutcome = outcome)
        if (outcome != HmaCallOutcome.NAME_NOT_FOUND) return observation
        val selectedAfter = read(platform::selected)
        observation = observation.copy(selectedAfter = selectedAfter)
        if (selectedAfter != selected) return observation
        return observation.copy(registeredPackagesAfter = read(platform::registeredPackages))
    }

    private suspend fun <T> read(call: () -> T): T {
        coroutineContext.ensureActive()
        val value = call()
        coroutineContext.ensureActive()
        return value
    }

    private fun failed(failure: Throwable): HmaInputMethodVisibilityObservation {
        if (failure is CancellationException) throw failure
        return HmaInputMethodVisibilityObservation(
            selected = null,
            failure = HmaInputMethodFailure(
                permissionDenied = failure is SecurityException,
                detail = PlatformFailureName.describe(failure),
            ),
        )
    }
}
