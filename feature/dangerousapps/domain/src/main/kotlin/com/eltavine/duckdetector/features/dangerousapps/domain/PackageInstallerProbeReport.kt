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

package com.eltavine.duckdetector.features.dangerousapps.domain

enum class PackageInstallerProbeState {
    NOT_COLLECTED,
    AVAILABLE,
    PARTIAL,
    CONTROL_MISMATCH,
    UNAVAILABLE,
    UNSUPPORTED,
}

/**
 * Relative package-existence evidence from a failing MODE_INHERIT_EXISTING session.
 * Target results are compared with two agreeing random absent controls; no fixed legacy code is assumed.
 */
data class PackageInstallerProbeReport(
    val state: PackageInstallerProbeState = PackageInstallerProbeState.NOT_COLLECTED,
    val evaluatedTargets: Int = 0,
    val totalTargets: Int = 0,
    val failedTargets: Int = 0,
) {
    val incomplete: Boolean
        get() = state == PackageInstallerProbeState.PARTIAL ||
            state == PackageInstallerProbeState.CONTROL_MISMATCH ||
            state == PackageInstallerProbeState.UNAVAILABLE
}
