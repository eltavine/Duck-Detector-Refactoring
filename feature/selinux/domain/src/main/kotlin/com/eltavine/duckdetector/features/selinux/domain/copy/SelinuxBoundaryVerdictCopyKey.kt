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

package com.eltavine.duckdetector.features.selinux.domain.copy

import com.eltavine.duckdetector.features.selinux.domain.SelinuxIsolatedBoundaryVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxTiocstiBoundaryVerdict

/** Maps the TIOCSTI boundary verdict to its localized label without touching the canonical [label]. */
fun SelinuxTiocstiBoundaryVerdict.copyKey(): SelinuxCommonCopyKey = when (this) {
    SelinuxTiocstiBoundaryVerdict.DENIED_EACCES -> SelinuxCommonCopyKey.BOUNDARY_VERDICT_DENIED_EACCES
    SelinuxTiocstiBoundaryVerdict.NOT_DENIED -> SelinuxCommonCopyKey.BOUNDARY_VERDICT_NOT_DENIED
    SelinuxTiocstiBoundaryVerdict.ALLOWED -> SelinuxCommonCopyKey.BOUNDARY_VERDICT_TIOCSTI_SUCCEEDED
    SelinuxTiocstiBoundaryVerdict.UNAVAILABLE -> SelinuxCommonCopyKey.VALUE_UNAVAILABLE
    SelinuxTiocstiBoundaryVerdict.INCONCLUSIVE -> SelinuxCommonCopyKey.VALUE_INCONCLUSIVE
}

/** Maps the isolated app-data boundary verdict to its localized label. */
fun SelinuxIsolatedBoundaryVerdict.copyKey(): SelinuxCommonCopyKey = when (this) {
    SelinuxIsolatedBoundaryVerdict.DENIED_EACCES -> SelinuxCommonCopyKey.BOUNDARY_VERDICT_DENIED_EACCES
    SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING -> SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_ENFORCING
    SelinuxIsolatedBoundaryVerdict.ALLOWED_PERMISSIVE -> SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_PERMISSIVE
    SelinuxIsolatedBoundaryVerdict.UNSUPPORTED -> SelinuxCommonCopyKey.VALUE_UNSUPPORTED
    SelinuxIsolatedBoundaryVerdict.UNAVAILABLE -> SelinuxCommonCopyKey.VALUE_UNAVAILABLE
    SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE -> SelinuxCommonCopyKey.VALUE_INCONCLUSIVE
}
