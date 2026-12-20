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

import com.eltavine.duckdetector.features.lsposed.domain.StartupIoReference

/** LSPosed-disabled ordinary minus isolated syscw, in acquisition order. See EVIDENCE.md. */
internal fun startupIoReference(fingerprint: String, kernel: String, debuggable: Boolean): StartupIoReference? {
    if (debuggable || fingerprint != "google/sdk_gphone64_arm64/emu64a:15/AE3A.240806.043/12960925:userdebug/dev-keys" ||
        kernel != "6.6.30-android15-8-gdd9c02ccfe27-ab11987101-4k"
    ) return null
    return StartupIoReference("Google APIs ARM64 r9 · LSPosed off", listOf(
        6, 6, 4, 5, 4, 6, 6, 6, 7, 6, // Stock
        6, 4, 6, 6, 6, 5, 4, 6, 6, 5, // Magisk only
        6, 5, 8, 8, 7, 8, 6, 7, 8, 8, // Magisk built-in
        5, 4, 7, 5, 7, 3, 6, 9, 8, 5, // Zygisk Next
        6, 7, 7, 7, 7, 6, 7, 8, 8, 8, // ReZygisk
        7, 5, 7, 6, 7, 8, 7, 7, 7, 7, // NeoZygisk
    ))
}
