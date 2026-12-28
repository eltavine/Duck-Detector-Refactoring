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

package com.eltavine.duckdetector.features.selinux.ui.copy

import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxAvcCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxDiagnosticCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxHeadlineCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxImpactCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxRowsCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxSectionCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxSidtabCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxTimingCopyKey

internal fun expectedResourceId(key: SelinuxCopyKey): Int = when (key) {
    is SelinuxAvcCopyKey -> expectedAvcId(key)
    is SelinuxCommonCopyKey -> expectedCommonId(key)
    is SelinuxDiagnosticCopyKey -> expectedDiagnosticId(key)
    is SelinuxHeadlineCopyKey -> expectedHeadlineId(key)
    is SelinuxImpactCopyKey -> expectedImpactId(key)
    is SelinuxRowsCopyKey -> expectedRowsId(key)
    is SelinuxSectionCopyKey -> expectedSectionId(key)
    is SelinuxSidtabCopyKey -> expectedSidtabId(key)
    is SelinuxTimingCopyKey -> expectedTimingId(key)
    else -> throw AssertionError("unknown SELinux copy key: $key")
}
