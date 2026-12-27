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

package com.eltavine.duckdetector.features.selinux.domain

import com.eltavine.duckdetector.core.evidence.DomainVerdict
import org.junit.Assert.assertEquals
import org.junit.Test

class SelinuxBoundaryVerdictTest {

    private fun report(mode: SelinuxMode, result: SelinuxCheckResult) = SelinuxReport(
        stage = SelinuxStage.READY,
        mode = mode,
        resolvedStatusLabel = mode.name,
        filesystemMounted = true,
        paradoxDetected = false,
        methods = listOf(result),
        processContext = null,
        contextType = null,
        policyAnalysis = null,
        auditIntegrity = null,
        androidVersion = "14",
        apiLevel = 34,
    )

    private fun tiocsti(isSecure: Boolean?) = SelinuxCheckResult(
        method = SelinuxOracle.TIOCSTI_BOUNDARY.label,
        status = "status",
        isSecure = isSecure,
        permissionDenied = false,
        oracle = SelinuxOracle.TIOCSTI_BOUNDARY,
        tiocstiBoundary = SelinuxTiocstiBoundaryReading(
            verdict = if (isSecure == false) SelinuxTiocstiBoundaryVerdict.NOT_DENIED
            else SelinuxTiocstiBoundaryVerdict.DENIED_EACCES,
        ),
    )

    private fun isolated(isSecure: Boolean?) = SelinuxCheckResult(
        method = SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY.label,
        status = "status",
        isSecure = isSecure,
        permissionDenied = false,
        oracle = SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY,
        isolatedBoundary = SelinuxIsolatedBoundaryReading(
            verdict = if (isSecure == false) SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING
            else SelinuxIsolatedBoundaryVerdict.DENIED_EACCES,
        ),
    )

    @Test
    fun `strong boundary observations are danger while enforcing and unknown`() {
        assertEquals(DomainVerdict.DANGER, report(SelinuxMode.ENFORCING, tiocsti(false)).toPackedDomainVerdict())
        assertEquals(DomainVerdict.DANGER, report(SelinuxMode.UNKNOWN, tiocsti(false)).toPackedDomainVerdict())
        assertEquals(DomainVerdict.DANGER, report(SelinuxMode.ENFORCING, isolated(false)).toPackedDomainVerdict())
        assertEquals(DomainVerdict.DANGER, report(SelinuxMode.UNKNOWN, isolated(false)).toPackedDomainVerdict())
    }

    @Test
    fun `denied and unavailable boundary observations do not raise danger`() {
        assertEquals(DomainVerdict.ALL_CLEAR, report(SelinuxMode.ENFORCING, tiocsti(true)).toPackedDomainVerdict())
        assertEquals(DomainVerdict.ALL_CLEAR, report(SelinuxMode.ENFORCING, tiocsti(null)).toPackedDomainVerdict())
        assertEquals(DomainVerdict.ALL_CLEAR, report(SelinuxMode.ENFORCING, isolated(true)).toPackedDomainVerdict())
        assertEquals(DomainVerdict.ALL_CLEAR, report(SelinuxMode.ENFORCING, isolated(null)).toPackedDomainVerdict())
    }
}
