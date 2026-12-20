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

package com.eltavine.duckdetector.features.zygisk.data.startup

import com.eltavine.duckdetector.features.zygisk.domain.StartupReference
import com.eltavine.duckdetector.features.zygisk.domain.WriteControl

// Each role has 30 stock and 30 Magisk-only observations. Both standalone
// and full scans contribute so ordinary-process startup modes remain distinct.
internal fun startupReference(fingerprint: String, kernel: String, debuggable: Boolean): StartupReference? {
    if (debuggable || fingerprint != "google/sdk_gphone64_arm64/emu64a:15/AE3A.240806.043/12960925:userdebug/dev-keys" ||
        kernel != "6.6.30-android15-8-gdd9c02ccfe27-ab11987101-4k"
    ) return null
    return StartupReference(
        name = "Google APIs ARM64 r9 · stock + Magisk without Zygisk",
        ordinary = buildList {
            // Stock
            repeat(8) { add(WriteControl(20, 1752)) }
            repeat(12) { add(WriteControl(21, 1760)) }
            add(WriteControl(22, 1768))
            repeat(3) { add(WriteControl(22, 2587)) }
            repeat(6) { add(WriteControl(23, 2595)) }
            // Magisk CI, Zygisk disabled
            repeat(9) { add(WriteControl(20, 1752)) }
            repeat(11) { add(WriteControl(21, 1760)) }
            add(WriteControl(22, 1768))
            repeat(4) { add(WriteControl(22, 2587)) }
            repeat(5) { add(WriteControl(23, 2595)) }
        },
        isolated = buildList {
            // Stock
            repeat(12) { add(WriteControl(15, 1319)) }
            repeat(17) { add(WriteControl(16, 1327)) }
            add(WriteControl(17, 1335))
            // Magisk CI, Zygisk disabled
            repeat(17) { add(WriteControl(15, 1319)) }
            repeat(12) { add(WriteControl(16, 1327)) }
            add(WriteControl(17, 1335))
        },
    )
}
