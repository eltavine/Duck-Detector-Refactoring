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

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.selinux.domain.AppZygoteCarrierSupportState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAppZygoteTimingVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditEvidence
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditIntegrityAnalysis
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditIntegrityState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAvcLookupCollection
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAvcLookupProfile
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
import com.eltavine.duckdetector.features.selinux.domain.SelinuxContextValidityReading
import com.eltavine.duckdetector.features.selinux.domain.SelinuxContextValidityVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxIsolatedBoundaryVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxMode
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyRule
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyRuleSet
import com.eltavine.duckdetector.features.selinux.domain.SelinuxProcAttrCurrentVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxReport
import com.eltavine.duckdetector.features.selinux.domain.SelinuxRuleVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxSidtabVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxStage
import com.eltavine.duckdetector.features.selinux.domain.SelinuxStatusAbiRequest
import com.eltavine.duckdetector.features.selinux.domain.SelinuxStatusAbiReading
import com.eltavine.duckdetector.features.selinux.domain.SelinuxStatusAbiVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxTiocstiBoundaryVerdict
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxHeadlineCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxImpactCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxRowsCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxTextArg
import com.eltavine.duckdetector.features.selinux.presentation.SelinuxCardModelMapper
import com.eltavine.duckdetector.features.selinux.presentation.copy.SelinuxUiCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxCardCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SelinuxTypedCopyTest {
    private fun UiText.copyKey(): SelinuxCopyKey {
        val raw = when (this) {
            is UiText.Message -> key
            is UiText.Plural -> key
            is UiText.Literal -> error("expected a keyed text, got literal: $value")
        }
        val wrapped = raw as? SelinuxUiCopyKey ?: error("foreign key: $raw")
        return wrapped.key
    }

    private fun DomainCopyText<SelinuxCopyKey>.copyKey(): SelinuxCopyKey = when (this) {
        is DomainCopyText.Message<SelinuxCopyKey> -> key
        is DomainCopyText.Plural<SelinuxCopyKey> -> key
        is DomainCopyText.Literal -> error("expected keyed text")
        is DomainCopyText.Join -> error("SELinux presentation copy does not produce joined descriptors")
    }

    @Test
    fun `every enum copy label is typed and protocol context verdicts stay literal`() {
        val enumCases: List<Pair<String, List<UiText>>> = listOf(
            "oracle" to SelinuxOracle.entries.map { it.copyLabel() },
            "abi request" to SelinuxStatusAbiRequest.entries.map { it.copyLabel() },
            "abi verdict" to SelinuxStatusAbiVerdict.entries.map { it.copyLabel() },
            "proc attr verdict" to SelinuxProcAttrCurrentVerdict.entries.map { it.copyLabel() },
            "rule verdict" to SelinuxRuleVerdict.entries.map { it.copyLabel() },
            "sidtab verdict" to SelinuxSidtabVerdict.entries.map { it.copyLabel() },
            "avc profile" to SelinuxAvcLookupProfile.entries.map { it.copyLabel() },
            "avc collection" to SelinuxAvcLookupCollection.entries.map { it.copyLabel() },
            "app zygote timing" to SelinuxAppZygoteTimingVerdict.entries.map { it.copyLabel() },
            "tiocsti boundary verdict" to SelinuxTiocstiBoundaryVerdict.entries.map { it.copyLabel() },
            "isolated boundary verdict" to SelinuxIsolatedBoundaryVerdict.entries.map { it.copyLabel() },
        )
        enumCases.forEach { (name, labels) ->
            assertTrue("$name should not be empty", labels.isNotEmpty())
            labels.forEach { label ->
                assertTrue("$name should use feature keys: $label", label.copyKey() is SelinuxCommonCopyKey)
            }
        }
        assertEquals(18, SelinuxOracle.entries.size)
        assertEquals(7, SelinuxSidtabVerdict.entries.size)
        val contextLabels = SelinuxContextValidityVerdict.entries.associateWith { it.copyLabel() }
        assertEquals(UiText.Literal("00"), contextLabels[SelinuxContextValidityVerdict.CLEAN])
        assertEquals(UiText.Literal("11"), contextLabels[SelinuxContextValidityVerdict.KSU_PRESENT])
        assertEquals(UiText.Literal("01/10"), contextLabels[SelinuxContextValidityVerdict.AMBIGUOUS])
        assertEquals(
            SelinuxCommonCopyKey.CONTEXT_VERDICT_SELF_TEST_FAILED,
            contextLabels[SelinuxContextValidityVerdict.SELF_TEST_FAILED]!!.copyKey(),
        )
        assertEquals(
            SelinuxCommonCopyKey.CONTEXT_VERDICT_UNSUPPORTED,
            contextLabels[SelinuxContextValidityVerdict.UNSUPPORTED]!!.copyKey(),
        )
    }

    @Test
    fun `policy rule display is localized without changing canonical identity`() {
        val dirty = SelinuxPolicyRule(SelinuxPolicyRuleSet.DIRTY_SEPOLICY, "allow_x", SelinuxRuleVerdict.DENIED)
        assertEquals("Dirty sepolicy rule: allow_x", dirty.method)
        assertEquals(UiText.Literal("allow_x"), dirty.copyDisplayName(dirty.method))
        val observed = SelinuxPolicyRule(
            SelinuxPolicyRuleSet.POLICY_OBSERVATION, "allow_y", SelinuxRuleVerdict.ALLOWED,
        )
        assertEquals(UiText.Literal(observed.method), observed.copyDisplayName(observed.method))
        val droidspaces = SelinuxPolicyRule(SelinuxPolicyRuleSet.DROIDSPACES, "allow_z", SelinuxRuleVerdict.DENIED)
        val droidDisplay = droidspaces.copyDisplayName(droidspaces.method) as UiText.Message
        assertEquals(SelinuxUiCopyKey(SelinuxCommonCopyKey.RULE_SET_DROIDSPACES_PREFIX), droidDisplay.key)
        assertEquals(listOf(TextArg.Nested(UiText.Literal("allow_z"))), droidDisplay.args)
        val msd = SelinuxPolicyRule(SelinuxPolicyRuleSet.MSD, "allow_w", SelinuxRuleVerdict.UNAVAILABLE)
        val msdDisplay = msd.copyDisplayName(msd.method) as UiText.Message
        assertEquals(SelinuxUiCopyKey(SelinuxCommonCopyKey.RULE_SET_MSD_PREFIX), msdDisplay.key)
        assertEquals(listOf(TextArg.Nested(UiText.Literal("allow_w"))), msdDisplay.args)
        assertEquals("Droidspaces checker: allow_z", droidspaces.method)
        val result = SelinuxCheckResult(
            method = droidspaces.method,
            status = droidspaces.verdict.label,
            isSecure = false,
            permissionDenied = false,
            policyRule = droidspaces,
        )
        assertEquals(droidDisplay, result.typedRuleDisplay())
        assertEquals(UiText.Literal(droidspaces.method), result.typedMethod())
        assertEquals(selMsg(SelinuxCommonCopyKey.RULE_VERDICT_DENIED), result.typedStatus())
        val unknown = SelinuxCheckResult(
            method = "canonical.rule.unknown",
            status = "raw rule status",
            isSecure = null,
            permissionDenied = false,
        )
        assertEquals(UiText.Literal("canonical.rule.unknown"), unknown.typedRuleDisplay())
        assertEquals(UiText.Literal("raw rule status"), unknown.typedStatus())
    }

    @Test
    fun `typed status and details win while raw evidence stays intact`() {
        val raw = SelinuxCheckResult(
            method = "custom.raw.method",
            status = "raw status text",
            isSecure = null,
            permissionDenied = false,
            details = "raw detail paragraph",
        )
        assertEquals(UiText.Literal("custom.raw.method"), raw.typedMethod())
        assertEquals(UiText.Literal("raw status text"), raw.typedStatus())
        assertEquals(listOf(UiText.Literal("raw detail paragraph")), raw.typedDetails())
        val typedStatus = selMsg(SelinuxCommonCopyKey.VALUE_SCANNING)
        val typedDetail = DomainCopyText.Plural<SelinuxCopyKey>(
            SelinuxRowsCopyKey.AUDIT_HIT_COUNT,
            count = 3,
            args = listOf(DomainCopyArg.Count(3)),
        )
        val typed = raw.copy(
            status = "canonical export status",
            statusCopy = DomainCopyText.Message<SelinuxCopyKey>(SelinuxCommonCopyKey.VALUE_SCANNING, emptyList()),
            detailCopy = listOf(typedDetail),
        )
        assertEquals("canonical export status", typed.status)
        assertEquals("raw detail paragraph", typed.details)
        assertEquals(typedStatus, typed.typedStatus())
        val detail = typed.typedDetails().single() as UiText.Plural
        assertEquals(SelinuxUiCopyKey(SelinuxRowsCopyKey.AUDIT_HIT_COUNT), detail.key)
        assertEquals(3L, detail.count)
        assertEquals(listOf(TextArg.Count(3)), detail.args)
        assertEquals(listOf(UiText.Literal("raw detail paragraph")), raw.copy(detailCopy = emptyList()).typedDetails())
        assertEquals(emptyList<UiText>(), raw.copy(details = "  ").typedDetails())
    }

    @Test
    fun `structured verdicts feed typed status when producer copy is absent`() {
        val context = SelinuxCheckResult(
            method = SelinuxOracle.CONTEXT_VALIDITY.label,
            status = "Self-test failed",
            isSecure = null,
            permissionDenied = false,
            oracle = SelinuxOracle.CONTEXT_VALIDITY,
            contextValidity = SelinuxContextValidityReading(
                verdict = SelinuxContextValidityVerdict.SELF_TEST_FAILED,
                carrier = AppZygoteCarrierSupportState.AVAILABLE,
            ),
        )
        assertEquals(selMsg(SelinuxCommonCopyKey.CONTEXT_VERDICT_SELF_TEST_FAILED), context.typedStatus())
        assertEquals(
            selMsg(SelinuxCommonCopyKey.ORACLE_CONTEXT_VALIDITY),
            context.typedMethod(),
        )
        assertEquals("Self-test failed", context.status)
        val clean = context.copy(
            status = "00",
            contextValidity = context.contextValidity!!.copy(verdict = SelinuxContextValidityVerdict.CLEAN),
        )
        assertEquals(UiText.Literal("00"), clean.typedStatus())
        val abi = context.copy(
            status = "ABI violation",
            contextValidity = null,
            statusAbi = SelinuxStatusAbiReading(verdict = SelinuxStatusAbiVerdict.ABI_VIOLATION),
        )
        assertEquals(selMsg(SelinuxCommonCopyKey.ABI_VERDICT_VIOLATION), abi.typedStatus())
        val rawStatus = abi.copy(
            method = "raw.method",
            status = "raw.status",
            contextValidity = null,
            statusAbi = null,
            oracle = null,
        )
        assertEquals(UiText.Literal("raw.status"), rawStatus.typedStatus())
    }

    @Test
    fun `audit hit count is plural with matching count argument`() {
        val rows = buildAuditRowsCopy(
            SelinuxAuditIntegrityAnalysis(
                state = SelinuxAuditIntegrityState.CLEAR,
                residueHits = emptyList(),
                runtimeHits = listOf(
                    SelinuxAuditEvidence("probe_one", "value_one"),
                    SelinuxAuditEvidence("probe_two", "value_two"),
                ),
                sideChannelHits = emptyList(),
                logcatChecked = true,
                notes = emptyList(),
            ),
        )
        val row = rows.single {
            (it.label as? UiText.Message)?.key == SelinuxUiCopyKey(SelinuxRowsCopyKey.AUDIT_RUNTIME_MARKERS)
        }
        val count = row.value as UiText.Plural
        assertEquals(SelinuxUiCopyKey(SelinuxRowsCopyKey.AUDIT_HIT_COUNT), count.key)
        assertEquals(2L, count.count)
        assertEquals(listOf(TextArg.Count(2)), count.args)
        val detail = row.detail.single() as UiText.Message
        assertEquals(SelinuxUiCopyKey(SelinuxRowsCopyKey.AUDIT_RUNTIME_HITS_DETAIL), detail.key)
        assertEquals(emptyList<TextArg>(), detail.args)
        val evidenceOne = rows.single { it.label == UiText.Literal("probe_one") }
        assertEquals(UiText.Literal("value_one"), evidenceOne.value)
        val evidenceTwo = rows.single { it.label == UiText.Literal("probe_two") }
        assertEquals(UiText.Literal("value_two"), evidenceTwo.value)
    }

    @Test
    fun `audit rows distinguish not observed from unavailable`() {
        fun row(logcatChecked: Boolean): UiText {
            val rows = buildAuditRowsCopy(
                SelinuxAuditIntegrityAnalysis(
                    state = SelinuxAuditIntegrityState.CLEAR,
                    residueHits = emptyList(),
                    runtimeHits = emptyList(),
                    sideChannelHits = emptyList(),
                    logcatChecked = logcatChecked,
                    notes = emptyList(),
                ),
            )
            return rows.single {
                (it.label as? UiText.Message)?.key == SelinuxUiCopyKey(SelinuxRowsCopyKey.AUDIT_RUNTIME_MARKERS)
            }.value
        }
        assertEquals(selMsg(SelinuxCommonCopyKey.VALUE_NOT_OBSERVED), row(true))
        assertEquals(selMsg(SelinuxCommonCopyKey.VALUE_UNAVAILABLE), row(false))
    }

    @Test
    fun `card builder supplies complete typed copy for loading failed and ready states`() {
        val mapper = SelinuxCardModelMapper()
        val loadingReport = SelinuxReport.loading()
        val loading = mapper.map(loadingReport)
        assertEquals(buildSelinuxCardCopy(loadingReport), loading.copy)
        val loadingCopy = requireNotNull(loading.copy)
        assertEquals(SelinuxHeadlineCopyKey.TITLE, loadingCopy.title.copyKey())
        assertEquals("SELinux", loading.title)
        assertTrue(loadingCopy.verdict.copyKey() is SelinuxHeadlineCopyKey)
        assertTrue(loadingCopy.impactItems.any { (it.text as? UiText.Message)?.key == SelinuxUiCopyKey(SelinuxImpactCopyKey.LOADING_GATHERING) })
        val failed = buildSelinuxCardCopy(SelinuxReport.failed("probe blew up"))
        assertEquals("probe blew up", (failed.impactItems.first().text as UiText.Literal).value)
        assertEquals(SelinuxHeadlineCopyKey.VERDICT_FAILED, failed.verdict.copyKey())
        val rawMethod = SelinuxCheckResult(
            method = "legacy raw method",
            status = "legacy raw status",
            isSecure = null,
            permissionDenied = false,
        )
        val readyReport = SelinuxReport.loading().copy(
            stage = SelinuxStage.READY,
            mode = SelinuxMode.ENFORCING,
            methods = listOf(rawMethod),
        )
        val ready = buildSelinuxCardCopy(readyReport)
        assertTrue(ready.methodRows.any { it.label == UiText.Literal("legacy raw method") })
        assertTrue(ready.methodRows.any { it.value == UiText.Literal("legacy raw status") })
        val keys = collectKeys(ready)
        assertTrue(keys.isNotEmpty())
        assertTrue(keys.all { it is Enum<*> })
        assertFalse(ready.references.isEmpty())
        assertNotNull(ready.headerFacts.firstOrNull())
    }

    private fun collectKeys(copy: SelinuxCardCopy): Set<SelinuxCopyKey> {
        val keys = mutableSetOf<SelinuxCopyKey>()
        keys.collectText(copy.title)
        copy.subtitle.forEach { keys.collectText(it) }
        keys.collectText(copy.verdict)
        copy.summary.forEach { keys.collectText(it) }
        copy.headerFacts.forEach { keys.collectText(it.label); keys.collectText(it.value) }
        (copy.stateRows + copy.methodRows + copy.policyRows + copy.auditRows + copy.deviceRows).forEach {
            keys.collectText(it.label); keys.collectText(it.value)
            it.detail.orEmpty().forEach { d -> keys.collectText(d) }
        }
        (copy.impactItems + copy.policyNotes + copy.auditNotes).forEach { keys.collectText(it.text) }
        copy.references.forEach { keys.collectText(it) }
        return keys
    }

    private fun MutableSet<SelinuxCopyKey>.collectText(text: UiText) {
        when (text) {
            is UiText.Message -> {
                this += (text.key as SelinuxUiCopyKey).key
                text.args.forEach { collectArg(it) }
            }
            is UiText.Plural -> {
                this += (text.key as SelinuxUiCopyKey).key
                text.args.forEach { collectArg(it) }
            }
            is UiText.Literal -> Unit
        }
    }

    private fun MutableSet<SelinuxCopyKey>.collectArg(arg: TextArg) {
        when (arg) {
            is TextArg.Nested -> collectText(arg.text)
            is TextArg.Literal, is TextArg.Count -> Unit
        }
    }
}
