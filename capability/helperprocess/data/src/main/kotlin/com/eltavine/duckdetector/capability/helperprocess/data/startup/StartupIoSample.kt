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

package com.eltavine.duckdetector.capability.helperprocess.data.startup

/** Character counts are optional so missing byte fields never invalidate call-count observations. */
public data class StartupIoCounters(
    val syscr: Long,
    val syscw: Long,
    val rchar: Long? = null,
    val wchar: Long? = null,
    val nameBytes: Int = 0,
)

public data class StartupIoPair(val ordinary: StartupIoCounters, val isolated: StartupIoCounters)

public data class StartupIoSample(
    val pairs: List<StartupIoPair> = emptyList(),
    val error: String? = null,
    val supported: Boolean = true,
    val kernel: String = "",
)

// Nonuniform lengths and randomized order distinguish a name response from linear time drift.
// Each service verifies its actual system-assigned name before taking a measurement.
private val instanceLengths = listOf(5..10, 18..24, 35..46)

internal fun startupInstances(): List<String> =
    instanceLengths.map { "x".repeat(it.random()) }.shuffled()

internal fun String.isStartupInstance(): Boolean = instanceLengths.any { length in it } && all { it == 'x' }

internal const val ORDINARY_SUFFIX = ":duck_startup_normal"
internal const val ISOLATED_SUFFIX = ":duck_startup_isolated"

internal fun expectedNameBytes(packageName: String, serviceClass: String, instance: String?): Int {
    val name = if (instance == null) packageName + ORDINARY_SUFFIX
        else "$packageName$ISOLATED_SUFFIX:$serviceClass:$instance"
    return name.toByteArray(Charsets.UTF_8).size
}
