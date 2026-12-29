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

package com.eltavine.duckdetector.features.selinux.presentation.typed

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.UiText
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
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxDiagnosticCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxHeadlineCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxImpactCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText
import com.eltavine.duckdetector.features.selinux.presentation.SelinuxCardModelMapper
import com.eltavine.duckdetector.features.selinux.presentation.copy.SelinuxUiCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Typed-copy behavior for the TIOCSTI and isolated app-data boundary presentation branches. */
class SelinuxBoundaryTypedCopyTest {

    private fun UiText.key(): SelinuxCopyKey {
        val raw = when (this) {
            is UiText.Message -> key
            is UiText.Plural -> key
            is UiText.Literal -> error("expected keyed text, got literal: $value")
        }
        return (raw as SelinuxUiCopyKey).key
    }

    private fun tiocsti(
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

    private fun isolated(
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

    private fun raw(oracle: SelinuxOracle, isSecure: Boolean?) = SelinuxCheckResult(
        method = oracle.label,
        status = "raw status",
        isSecure = isSecure,
        permissionDenied = false,
        oracle = oracle,
    )

    private fun report(mode: SelinuxMode, vararg methods: SelinuxCheckResult) = SelinuxReport(
        stage = SelinuxStage.READY,
        mode = mode,
        resolvedStatusLabel = mode.name,
        filesystemMounted = true,
        paradoxDetected = false,
        methods = methods.toList(),
        processContext = null,
        contextType = null,
        policyAnalysis = null,
        auditIntegrity = null,
        androidVersion = "14",
        apiLevel = 34,
    )

    @Test
    fun `boundary verdict labels and oracle names map to typed keys with canonical labels intact`() {
        val tiocstiKeys = mapOf(
            SelinuxTiocstiBoundaryVerdict.DENIED_EACCES to SelinuxCommonCopyKey.BOUNDARY_VERDICT_DENIED_EACCES,
            SelinuxTiocstiBoundaryVerdict.NOT_DENIED to SelinuxCommonCopyKey.BOUNDARY_VERDICT_NOT_DENIED,
            SelinuxTiocstiBoundaryVerdict.ALLOWED to SelinuxCommonCopyKey.BOUNDARY_VERDICT_TIOCSTI_SUCCEEDED,
            SelinuxTiocstiBoundaryVerdict.UNAVAILABLE to SelinuxCommonCopyKey.VALUE_UNAVAILABLE,
            SelinuxTiocstiBoundaryVerdict.INCONCLUSIVE to SelinuxCommonCopyKey.VALUE_INCONCLUSIVE,
        )
        assertEquals(SelinuxTiocstiBoundaryVerdict.entries.toSet(), tiocstiKeys.keys)
        tiocstiKeys.forEach { (verdict, key) -> assertEquals(key, verdict.copyLabel().key()) }
        assertEquals("Denied (EACCES)", SelinuxTiocstiBoundaryVerdict.DENIED_EACCES.label)
        assertEquals("Not denied by SELinux", SelinuxTiocstiBoundaryVerdict.NOT_DENIED.label)
        assertEquals("TIOCSTI succeeded", SelinuxTiocstiBoundaryVerdict.ALLOWED.label)

        val isolatedKeys = mapOf(
            SelinuxIsolatedBoundaryVerdict.DENIED_EACCES to SelinuxCommonCopyKey.BOUNDARY_VERDICT_DENIED_EACCES,
            SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING to SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_ENFORCING,
            SelinuxIsolatedBoundaryVerdict.ALLOWED_PERMISSIVE to SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_PERMISSIVE,
            SelinuxIsolatedBoundaryVerdict.UNSUPPORTED to SelinuxCommonCopyKey.VALUE_UNSUPPORTED,
            SelinuxIsolatedBoundaryVerdict.UNAVAILABLE to SelinuxCommonCopyKey.VALUE_UNAVAILABLE,
            SelinuxIsolatedBoundaryVerdict.INCONCLUSIVE to SelinuxCommonCopyKey.VALUE_INCONCLUSIVE,
        )
        assertEquals(SelinuxIsolatedBoundaryVerdict.entries.toSet(), isolatedKeys.keys)
        isolatedKeys.forEach { (verdict, key) -> assertEquals(key, verdict.copyLabel().key()) }
        assertEquals("Access allowed while enforcing", SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING.label)
        assertEquals("Access allowed (permissive)", SelinuxIsolatedBoundaryVerdict.ALLOWED_PERMISSIVE.label)

        val tiocstiOracle = raw(SelinuxOracle.TIOCSTI_BOUNDARY, false)
        assertEquals(SelinuxCommonCopyKey.ORACLE_TIOCSTI_BOUNDARY, tiocstiOracle.typedMethod().key())
        assertEquals(SelinuxOracle.TIOCSTI_BOUNDARY.label, tiocstiOracle.method)
        val isolatedOracle = raw(SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY, false)
        assertEquals(SelinuxCommonCopyKey.ORACLE_ISOLATED_APP_DATA_BOUNDARY, isolatedOracle.typedMethod().key())
        assertEquals(SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY.label, isolatedOracle.method)
    }

    @Test
    fun `structured boundary verdicts feed typed status and producer copy wins without altering raw fields`() {
        SelinuxTiocstiBoundaryVerdict.entries.forEach { verdict ->
            val result = tiocsti(verdict, null).copy(statusCopy = null)
            assertEquals(verdict.copyLabel().key(), result.typedStatus().key())
            assertEquals(verdict.label, result.status)
        }
        SelinuxIsolatedBoundaryVerdict.entries.forEach { verdict ->
            val result = isolated(verdict, null).copy(statusCopy = null)
            assertEquals(verdict.copyLabel().key(), result.typedStatus().key())
            assertEquals(verdict.label, result.status)
        }

        val detail = DomainCopyText.Message<SelinuxCopyKey>(SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_DENIED_EACCES)
        val producer = tiocsti(SelinuxTiocstiBoundaryVerdict.ALLOWED, false).copy(
            status = "canonical export status",
            details = "canonical export details",
            statusCopy = DomainCopyText.Message<SelinuxCopyKey>(SelinuxCommonCopyKey.BOUNDARY_VERDICT_NOT_DENIED),
            detailCopy = listOf(detail),
        )
        assertEquals(
            SelinuxCommonCopyKey.BOUNDARY_VERDICT_NOT_DENIED,
            producer.typedStatus().key(),
        )
        assertEquals("canonical export status", producer.status)
        assertEquals(listOf(selMsg(SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_DENIED_EACCES)), producer.typedDetails())
        assertEquals("canonical export details", producer.details)
    }

    @Test
    fun `enforcing boundary verdicts take priority over later findings and keep canonical verdicts`() {
        val mapper = SelinuxCardModelMapper()
        val both = report(
            SelinuxMode.ENFORCING,
            isolated(SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING, false),
            tiocsti(SelinuxTiocstiBoundaryVerdict.ALLOWED, false),
        )
        assertEquals(SelinuxHeadlineCopyKey.VERDICT_ENFORCING_TIOCSTI_BOUNDARY, buildVerdictCopy(both).key())
        assertEquals("Enforcing with TIOCSTI boundary not enforced", mapper.map(both).verdict)

        val isolatedFirst = report(
            SelinuxMode.ENFORCING,
            isolated(SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING, false),
            tiocsti(SelinuxTiocstiBoundaryVerdict.DENIED_EACCES, true),
            raw(SelinuxOracle.XXKSU_ACCESS_TAIL, false),
        )
        assertEquals(
            SelinuxHeadlineCopyKey.VERDICT_ENFORCING_ISOLATED_BOUNDARY,
            buildVerdictCopy(isolatedFirst).key(),
        )
        assertEquals("Enforcing with isolated app data access", mapper.map(isolatedFirst).verdict)
    }

    @Test
    fun `unknown mode boundary verdicts and summaries follow the boundary branches`() {
        val mapper = SelinuxCardModelMapper()
        val tiocsti = report(
            SelinuxMode.UNKNOWN,
            isolated(SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING, false),
            tiocsti(SelinuxTiocstiBoundaryVerdict.NOT_DENIED, false),
        )
        assertEquals(SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_TIOCSTI_BOUNDARY, buildVerdictCopy(tiocsti).key())
        assertEquals(
            listOf(SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_TIOCSTI_BOUNDARY),
            buildSummaryCopy(tiocsti).map { it.key() },
        )
        assertEquals("SELinux mode unknown with TIOCSTI boundary anomaly", mapper.map(tiocsti).verdict)

        val isolated = report(
            SelinuxMode.UNKNOWN,
            raw(SelinuxOracle.XXKSU_ACCESS_TAIL, false),
            isolated(SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING, false),
        )
        assertEquals(SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_ISOLATED_BOUNDARY, buildVerdictCopy(isolated).key())
        assertEquals(
            listOf(SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_ISOLATED_BOUNDARY),
            buildSummaryCopy(isolated).map { it.key() },
        )
        assertEquals("SELinux mode unknown with isolated app data access anomaly", mapper.map(isolated).verdict)

        val informational = report(
            SelinuxMode.UNKNOWN,
            tiocsti(SelinuxTiocstiBoundaryVerdict.INCONCLUSIVE, null, "Inconclusive"),
            isolated(SelinuxIsolatedBoundaryVerdict.ALLOWED_PERMISSIVE, null),
        )
        assertEquals(SelinuxHeadlineCopyKey.VERDICT_UNKNOWN, buildVerdictCopy(informational).key())
        assertEquals(
            listOf(SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_BASE),
            buildSummaryCopy(informational).map { it.key() },
        )
    }

    @Test
    fun `enforcing boundary summaries and impacts are typed reachable and still canonical in the model`() {
        val report = report(
            SelinuxMode.ENFORCING,
            tiocsti(SelinuxTiocstiBoundaryVerdict.ALLOWED, false),
            isolated(SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING, false),
        )
        assertEquals(
            listOf(
                SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_CLEAN,
                SelinuxHeadlineCopyKey.SUMMARY_EXTRA_TIOCSTI_BOUNDARY,
                SelinuxHeadlineCopyKey.SUMMARY_EXTRA_ISOLATED_BOUNDARY,
            ),
            buildSummaryCopy(report).map { it.key() },
        )
        val impacts = buildImpactItemsCopy(report)
        val model = SelinuxCardModelMapper().map(report)
        assertEquals(model.impactItems.size, impacts.size)
        assertEquals(SelinuxImpactCopyKey.TIOCSTI_BOUNDARY, impacts[impacts.size - 2].text.key())
        assertEquals(SelinuxImpactCopyKey.ISOLATED_BOUNDARY, impacts.last().text.key())
        assertEquals(DetectorStatus.danger(), impacts[impacts.size - 2].status)
        assertEquals(DetectorStatus.danger(), impacts.last().status)
        assertTrue(model.summary.contains("The ordinary app process observed TIOCSTI"))
        assertTrue(model.summary.contains("The isolated app process accessed the app data directory"))
        assertTrue(model.impactItems.any { it.status == DetectorStatus.danger() && it.text.contains("TIOCSTI") })
        assertTrue(model.impactItems.any { it.status == DetectorStatus.danger() && it.text.contains("isolated") })

        val informational = report(
            SelinuxMode.ENFORCING,
            tiocsti(SelinuxTiocstiBoundaryVerdict.ALLOWED, null),
            isolated(SelinuxIsolatedBoundaryVerdict.ALLOWED_PERMISSIVE, null),
        )
        assertEquals(SelinuxHeadlineCopyKey.VERDICT_ENFORCING, buildVerdictCopy(informational).key())
        assertEquals(
            listOf(SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_CLEAN),
            buildSummaryCopy(informational).map { it.key() },
        )
        val impactKeys = buildImpactItemsCopy(informational).map { it.text.key() }
        assertFalse(SelinuxImpactCopyKey.TIOCSTI_BOUNDARY in impactKeys)
        assertFalse(SelinuxImpactCopyKey.ISOLATED_BOUNDARY in impactKeys)
    }

    @Test
    fun `boundary method rows keep canonical severity and typed status values`() {
        val report = report(
            SelinuxMode.ENFORCING,
            tiocsti(SelinuxTiocstiBoundaryVerdict.DENIED_EACCES, true),
            tiocsti(SelinuxTiocstiBoundaryVerdict.ALLOWED, false),
            tiocsti(SelinuxTiocstiBoundaryVerdict.NOT_DENIED, null),
            isolated(SelinuxIsolatedBoundaryVerdict.DENIED_EACCES, true),
            isolated(SelinuxIsolatedBoundaryVerdict.ALLOWED_ENFORCING, false),
            isolated(SelinuxIsolatedBoundaryVerdict.ALLOWED_PERMISSIVE, null),
        )
        val rows = SelinuxCardModelMapper().map(report).methodRows
        assertEquals(
            listOf(
                DetectorStatus.allClear(),
                DetectorStatus.danger(),
                DetectorStatus.info(InfoKind.SUPPORT),
                DetectorStatus.allClear(),
                DetectorStatus.danger(),
                DetectorStatus.info(InfoKind.SUPPORT),
            ),
            rows.map { it.status },
        )
        assertEquals(
            listOf(
                SelinuxCommonCopyKey.BOUNDARY_VERDICT_DENIED_EACCES,
                SelinuxCommonCopyKey.BOUNDARY_VERDICT_TIOCSTI_SUCCEEDED,
                SelinuxCommonCopyKey.BOUNDARY_VERDICT_NOT_DENIED,
                SelinuxCommonCopyKey.BOUNDARY_VERDICT_DENIED_EACCES,
                SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_ENFORCING,
                SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_PERMISSIVE,
            ),
            buildMethodRowsCopy(report).map { it.value.key() },
        )
        assertEquals("TIOCSTI succeeded", rows[1].value)
        assertEquals("Access allowed while enforcing", rows[4].value)
    }
}
