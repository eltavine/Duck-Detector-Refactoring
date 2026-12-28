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

package com.eltavine.duckdetector.features.selinux.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
import com.eltavine.duckdetector.features.selinux.domain.SelinuxIsolatedBoundaryReading
import com.eltavine.duckdetector.features.selinux.domain.SelinuxIsolatedBoundaryVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxMode
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle
import com.eltavine.duckdetector.features.selinux.domain.SelinuxReport
import com.eltavine.duckdetector.features.selinux.domain.SelinuxStage
import com.eltavine.duckdetector.features.selinux.domain.SelinuxTiocstiBoundaryReading
import com.eltavine.duckdetector.features.selinux.domain.SelinuxTiocstiBoundaryVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SelinuxBoundaryPresentationTest {

    private fun tiocstiResult(
        verdict: SelinuxTiocstiBoundaryVerdict,
        isSecure: Boolean?,
        status: String = verdict.label,
    ) = SelinuxCheckResult(
        method = SelinuxOracle.TIOCSTI_BOUNDARY.label,
        status = status,
        isSecure = isSecure,
        permissionDenied = false,
        oracle = SelinuxOracle.TIOCSTI_BOUNDARY,
        tiocstiBoundary = SelinuxTiocstiBoundaryReading(verdict = verdict, tiocstiErrno = 13),
    )

    private fun isolatedResult(
        verdict: SelinuxIsolatedBoundaryVerdict,
        isSecure: Boolean?,
        status: String = verdict.label,
    ) = SelinuxCheckResult(
        method = SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY.label,
        status = status,
        isSecure = isSecure,
        permissionDenied = false,
        oracle = SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY,
        isolatedBoundary = SelinuxIsolatedBoundaryReading(verdict = verdict, enforceValue = 1),
    )

    private fun report(mode: SelinuxMode, method: SelinuxCheckResult) = SelinuxReport(
        stage = SelinuxStage.READY,
        mode = mode,
        resolvedStatusLabel = mode.name,
        filesystemMounted = true,
        paradoxDetected = false,
        methods = listOf(method),
        processContext = null,
        contextType = null,
        policyAnalysis = null,
        auditIntegrity = null,
        androidVersion = "14",
        apiLevel = 34,
    )

    @Test
    fun `tiocsti boundary bypass raises danger in row, verdict and impact`() {
        val model = SelinuxCardModelMapper().map(
            report(SelinuxMode.ENFORCING, tiocstiResult(SelinuxTiocstiBoundaryVerdict.ALLOWED, false)),
        )
        assertEquals(DetectorStatus.danger(), model.status)
        assertEquals(DetectorStatus.danger(), model.methodRows.single().status)
        assertEquals("Enforcing with TIOCSTI boundary not enforced", model.verdict)
        assertTrue(model.impactItems.any { it.status == DetectorStatus.danger() && it.text.contains("TIOCSTI") })
    }

    @Test
    fun `isolated app data access while enforcing raises danger`() {
        val model = SelinuxCardModelMapper().map(
            report(
                SelinuxMode.ENFORCING,
                isolatedResult(SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING, false),
            ),
        )
        assertEquals(DetectorStatus.danger(), model.status)
        assertEquals(DetectorStatus.danger(), model.methodRows.single().status)
        assertEquals("Enforcing with isolated app data access", model.verdict)
        assertTrue(model.impactItems.any { it.status == DetectorStatus.danger() && it.text.contains("isolated") })
    }

    @Test
    fun `denied boundary stays clear and unavailable stays informational`() {
        val denied = SelinuxCardModelMapper().map(
            report(SelinuxMode.ENFORCING, tiocstiResult(SelinuxTiocstiBoundaryVerdict.DENIED_EACCES, true)),
        )
        assertEquals(DetectorStatus.allClear(), denied.status)
        assertEquals(DetectorStatus.allClear(), denied.methodRows.single().status)
        val unavailable = SelinuxCardModelMapper().map(
            report(
                SelinuxMode.ENFORCING,
                isolatedResult(SelinuxIsolatedBoundaryVerdict.UNAVAILABLE, null, "Unavailable"),
            ),
        )
        assertEquals(DetectorStatus.allClear(), unavailable.status)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), unavailable.methodRows.single().status)
    }

    @Test
    fun `enforcing summary stays neutral when a boundary anomaly is present`() {
        val model = SelinuxCardModelMapper().map(
            report(SelinuxMode.ENFORCING, tiocstiResult(SelinuxTiocstiBoundaryVerdict.ALLOWED, false)),
        )
        assertTrue(model.summary.startsWith("SELinux is enforcing."))
        assertFalse(model.summary.contains("internally consistent"))
        assertTrue(model.summary.contains("TIOCSTI"))
    }

    @Test
    fun `clean enforcing summary does not claim internal consistency`() {
        val model = SelinuxCardModelMapper().map(
            report(SelinuxMode.ENFORCING, tiocstiResult(SelinuxTiocstiBoundaryVerdict.DENIED_EACCES, true)),
        )
        assertTrue(model.summary.startsWith("SELinux is enforcing."))
        assertFalse(model.summary.contains("internally consistent"))
    }

    @Test
    fun `unknown mode with a strong boundary result reports the anomaly`() {
        val model = SelinuxCardModelMapper().map(
            report(SelinuxMode.UNKNOWN, tiocstiResult(SelinuxTiocstiBoundaryVerdict.NOT_DENIED, false)),
        )
        assertEquals(DetectorStatus.danger(), model.status)
        assertEquals("SELinux mode unknown with TIOCSTI boundary anomaly", model.verdict)
        assertTrue(model.summary.contains("TIOCSTI"))
    }
}
