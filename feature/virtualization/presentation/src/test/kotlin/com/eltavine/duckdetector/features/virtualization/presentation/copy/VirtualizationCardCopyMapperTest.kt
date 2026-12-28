/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.eltavine.duckdetector.features.virtualization.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationReport
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalSeverity
import com.eltavine.duckdetector.features.virtualization.domain.countArg
import com.eltavine.duckdetector.features.virtualization.domain.rawArg
import org.junit.Assert.assertEquals
import org.junit.Test

class VirtualizationCardCopyMapperTest {
    private val mapper = VirtualizationCardCopyMapper

    @Test
    fun `loading describes every section and pending header without canonical parsing`() {
        val copy = mapper.map(VirtualizationReport.loading())

        assertCommonShell(copy)
        copy.subtitle.assertMessage(VirtualizationCopyKey.SUBTITLE_LOADING)
        copy.verdict.assertMessage(VirtualizationCopyKey.VERDICT_LOADING)
        copy.summary.assertMessage(VirtualizationCopyKey.SUMMARY_LOADING)
        assertEquals(
            listOf(
                VirtualizationCopyKey.FACT_DANGER,
                VirtualizationCopyKey.FACT_REVIEW,
                VirtualizationCopyKey.FACT_HOST,
                VirtualizationCopyKey.FACT_NATIVE,
            ),
            copy.headerFacts.map { it.label.asMessage().key },
        )
        copy.headerFacts.forEach { fact ->
            fact.value.assertMessage(VirtualizationCopyKey.VALUE_PENDING)
            assertStatus(fact.status, DetectionSeverity.INFO, InfoKind.SUPPORT)
        }
        assertEquals(1, copy.impactItems.size)
        copy.impactItems.single().text.assertMessage(VirtualizationCopyKey.IMPACT_LOADING)
        assertStatus(copy.impactItems.single().status, DetectionSeverity.INFO, InfoKind.SUPPORT)
    }

    @Test
    fun `failed report preserves raw error text in summary and impact`() {
        val rawError = "Binder transaction failed: /data/local/tmp/raw-error"
        val copy = mapper.map(VirtualizationReport.failed(rawError))

        assertCommonShell(copy)
        copy.subtitle.assertMessage(VirtualizationCopyKey.SUBTITLE_FAILED)
        copy.verdict.assertMessage(VirtualizationCopyKey.VERDICT_FAILED)
        copy.summary.assertLiteral(rawError)
        copy.headerFacts.forEach { fact ->
            fact.value.assertMessage(VirtualizationCopyKey.VALUE_ERROR)
            assertStatus(fact.status, DetectionSeverity.INFO, InfoKind.ERROR)
        }
        copy.impactItems.single().text.assertLiteral(rawError)
        assertStatus(copy.impactItems.single().status, DetectionSeverity.INFO, InfoKind.ERROR)
    }

    @Test
    fun `failed report uses typed summary copy and then semantic fallbacks`() {
        val custom = copyMessage(
            VirtualizationCopyId.HOST_ISSUE_INVENTORY_UNAVAILABLE,
            rawArg("/data/system/raw-packages.xml"),
        )
        val typed = mapper.map(
            VirtualizationReport.failed("ignored").copy(errorMessage = null, failedSummaryCopy = custom),
        )
        typed.summary.assertMessage(
            VirtualizationCopyKey.HOST_ISSUE_INVENTORY_UNAVAILABLE,
            listOf(TextArg.Literal("/data/system/raw-packages.xml")),
        )
        typed.impactItems.single().text.assertMessage(VirtualizationCopyKey.IMPACT_FAILED_FALLBACK)

        val fallback = mapper.map(VirtualizationReport.failed("ignored").copy(errorMessage = null))
        fallback.summary.assertMessage(VirtualizationCopyKey.SUMMARY_FAILED_FALLBACK)
        fallback.impactItems.single().text.assertMessage(VirtualizationCopyKey.IMPACT_FAILED_FALLBACK)

        val rawWins = mapper.map(
            VirtualizationReport.failed("/raw/error precedence").copy(failedSummaryCopy = custom),
        )
        rawWins.summary.assertLiteral("/raw/error precedence")
    }

    @Test
    fun `danger report maps counts, plural suffixes, header states and impacts`() {
        val rawCopyArgument = "/data/local/tmp/raw-evidence"
        val report = readyReport(
            coverage = false,
            signals = listOf(
                signal("danger", group = VirtualizationSignalGroup.ENVIRONMENT, severity = VirtualizationSignalSeverity.DANGER),
                signal("warning-1", group = VirtualizationSignalGroup.RUNTIME, severity = VirtualizationSignalSeverity.WARNING),
                signal("warning-2", group = VirtualizationSignalGroup.RUNTIME, severity = VirtualizationSignalSeverity.WARNING),
                signal("host", group = VirtualizationSignalGroup.HOST_APPS, severity = VirtualizationSignalSeverity.INFO),
            ),
            impacts = listOf(
                impact(
                    "canonical danger",
                    VirtualizationSignalSeverity.DANGER,
                    copy = copyMessage(VirtualizationCopyId.HOST_ISSUE_INVENTORY_UNAVAILABLE, rawArg(rawCopyArgument)),
                ),
                impact("raw fallback impact", VirtualizationSignalSeverity.WARNING),
                impact(
                    "canonical info",
                    VirtualizationSignalSeverity.INFO,
                    copy = copyPlural(
                        VirtualizationCopyId.VALUE_HIT_COUNT,
                        2,
                        rawArg("raw plural arg"),
                        countArg(2),
                    ),
                ),
                impact(
                    "canonical safe",
                    VirtualizationSignalSeverity.SAFE,
                    copy = copyLiteral("literal copy wins"),
                ),
            ),
        ).copy(
            environmentHitCount = 3,
            translationHitCount = 2,
            runtimeArtifactHitCount = 4,
            dexPathHitCount = 2,
            uidIdentityHitCount = 1,
            honeypotHitCount = 1,
            hostAppCorroborationCount = 2,
        )

        val copy = mapper.map(report)

        assertCommonShell(copy)
        val subtitleKeys = copy.subtitle.keysInOrder()
        assertEquals(4, subtitleKeys.count { it == VirtualizationCopyKey.JOIN_INLINE })
        assertEquals(
            listOf(
                VirtualizationCopyKey.SUBTITLE_READY,
                VirtualizationCopyKey.SUBTITLE_SUFFIX_DEX,
                VirtualizationCopyKey.SUBTITLE_SUFFIX_UID,
                VirtualizationCopyKey.SUBTITLE_SUFFIX_TRAPS,
                VirtualizationCopyKey.SUBTITLE_SUFFIX_HOST_APPS,
            ),
            subtitleKeys.filterNot { it == VirtualizationCopyKey.JOIN_INLINE },
        )
        val subtitleNodes = copy.subtitle.nodes()
        subtitleNodes.filterIsInstance<UiText.Message>()
            .single { it.key == VirtualizationCopyKey.SUBTITLE_READY }
            .assertMessage(
                VirtualizationCopyKey.SUBTITLE_READY,
                listOf(TextArg.Count(3), TextArg.Count(2), TextArg.Count(4)),
            )
        subtitleNodes.filterIsInstance<UiText.Message>()
            .single { it.key == VirtualizationCopyKey.SUBTITLE_SUFFIX_DEX }
            .assertMessage(VirtualizationCopyKey.SUBTITLE_SUFFIX_DEX, listOf(TextArg.Count(2)))
        subtitleNodes.filterIsInstance<UiText.Message>()
            .single { it.key == VirtualizationCopyKey.SUBTITLE_SUFFIX_UID }
            .assertMessage(VirtualizationCopyKey.SUBTITLE_SUFFIX_UID, listOf(TextArg.Count(1)))
        subtitleNodes.filterIsInstance<UiText.Plural>()
            .single { it.key == VirtualizationCopyKey.SUBTITLE_SUFFIX_TRAPS }
            .assertPlural(VirtualizationCopyKey.SUBTITLE_SUFFIX_TRAPS, 1, listOf(TextArg.Count(1)))
        subtitleNodes.filterIsInstance<UiText.Plural>()
            .single { it.key == VirtualizationCopyKey.SUBTITLE_SUFFIX_HOST_APPS }
            .assertPlural(VirtualizationCopyKey.SUBTITLE_SUFFIX_HOST_APPS, 2, listOf(TextArg.Count(2)))

        copy.verdict.assertPlural(VirtualizationCopyKey.VERDICT_DANGER, 1, listOf(TextArg.Count(1)))
        copy.summary.assertMessage(VirtualizationCopyKey.SUMMARY_DANGER)
        assertEquals(
            listOf(
                VirtualizationCopyKey.FACT_DANGER,
                VirtualizationCopyKey.FACT_REVIEW,
                VirtualizationCopyKey.FACT_HOST,
                VirtualizationCopyKey.FACT_NATIVE,
            ),
            copy.headerFacts.map { it.label.asMessage().key },
        )
        copy.headerFacts[0].value.assertMessage(VirtualizationCopyKey.VALUE_COUNT, listOf(TextArg.Count(1)))
        assertStatus(copy.headerFacts[0].status, DetectionSeverity.DANGER)
        copy.headerFacts[1].value.assertMessage(VirtualizationCopyKey.VALUE_COUNT, listOf(TextArg.Count(2)))
        assertStatus(copy.headerFacts[1].status, DetectionSeverity.WARNING)
        copy.headerFacts[2].value.assertMessage(VirtualizationCopyKey.VALUE_COUNT, listOf(TextArg.Count(2)))
        assertStatus(copy.headerFacts[2].status, DetectionSeverity.INFO, InfoKind.SUPPORT)
        copy.headerFacts[3].value.assertMessage(VirtualizationCopyKey.VALUE_NOT_AVAILABLE)
        assertStatus(copy.headerFacts[3].status, DetectionSeverity.INFO, InfoKind.SUPPORT)

        assertEquals(4, copy.impactItems.size)
        copy.impactItems[0].text.assertMessage(
            VirtualizationCopyKey.HOST_ISSUE_INVENTORY_UNAVAILABLE,
            listOf(TextArg.Literal(rawCopyArgument)),
        )
        assertStatus(copy.impactItems[0].status, DetectionSeverity.DANGER)
        copy.impactItems[1].text.assertLiteral("raw fallback impact")
        assertStatus(copy.impactItems[1].status, DetectionSeverity.WARNING)
        copy.impactItems[2].text.assertPlural(
            VirtualizationCopyKey.VALUE_HIT_COUNT,
            2,
            listOf(TextArg.Literal("raw plural arg"), TextArg.Count(2)),
        )
        assertStatus(copy.impactItems[2].status, DetectionSeverity.INFO, InfoKind.SUPPORT)
        copy.impactItems[3].text.assertLiteral("literal copy wins")
        assertStatus(copy.impactItems[3].status, DetectionSeverity.ALL_CLEAR)
        assertEquals(3, copy.references.size)
    }

    @Test
    fun `warning takes priority over host-only and reduced coverage`() {
        val report = readyReport(
            coverage = false,
            signals = listOf(
                signal("warning-1", group = VirtualizationSignalGroup.RUNTIME, severity = VirtualizationSignalSeverity.WARNING),
                signal("warning-2", group = VirtualizationSignalGroup.RUNTIME, severity = VirtualizationSignalSeverity.WARNING),
            ),
        )
        val copy = mapper.map(report)

        copy.subtitle.assertMessage(
            VirtualizationCopyKey.SUBTITLE_READY,
            listOf(TextArg.Count(0), TextArg.Count(0), TextArg.Count(0)),
        )
        copy.verdict.assertPlural(VirtualizationCopyKey.VERDICT_WARNING, 2, listOf(TextArg.Count(2)))
        copy.summary.assertMessage(VirtualizationCopyKey.SUMMARY_WARNING)
        copy.headerFacts[0].value.assertMessage(VirtualizationCopyKey.VALUE_COUNT, listOf(TextArg.Count(0)))
        assertStatus(copy.headerFacts[0].status, DetectionSeverity.INFO, InfoKind.SUPPORT)
        copy.headerFacts[1].value.assertMessage(VirtualizationCopyKey.VALUE_COUNT, listOf(TextArg.Count(2)))
        assertStatus(copy.headerFacts[1].status, DetectionSeverity.WARNING)
        copy.headerFacts[2].value.assertMessage(VirtualizationCopyKey.VALUE_COUNT, listOf(TextArg.Count(0)))
        assertStatus(copy.headerFacts[2].status, DetectionSeverity.ALL_CLEAR)
        copy.headerFacts[3].value.assertMessage(VirtualizationCopyKey.VALUE_NOT_AVAILABLE)
        assertStatus(copy.headerFacts[3].status, DetectionSeverity.INFO, InfoKind.SUPPORT)
        assertEquals(emptyList<Any>(), copy.impactItems)
    }

    @Test
    fun `host-only corroboration uses plural verdict and host support fact`() {
        val report = readyReport(
            signals = listOf(
                signal("host", group = VirtualizationSignalGroup.HOST_APPS, severity = VirtualizationSignalSeverity.INFO),
            ),
        ).copy(hostAppCorroborationCount = 2)
        val copy = mapper.map(report)

        assertEquals(
            listOf(
                VirtualizationCopyKey.JOIN_INLINE,
                VirtualizationCopyKey.SUBTITLE_READY,
                VirtualizationCopyKey.SUBTITLE_SUFFIX_HOST_APPS,
            ),
            copy.subtitle.keysInOrder(),
        )
        copy.subtitle.nodes().filterIsInstance<UiText.Plural>().single()
            .assertPlural(VirtualizationCopyKey.SUBTITLE_SUFFIX_HOST_APPS, 2, listOf(TextArg.Count(2)))
        copy.verdict.assertPlural(VirtualizationCopyKey.VERDICT_HOST_ONLY, 2, listOf(TextArg.Count(2)))
        copy.summary.assertMessage(VirtualizationCopyKey.SUMMARY_HOST_ONLY)
        assertStatus(copy.headerFacts[0].status, DetectionSeverity.ALL_CLEAR)
        assertStatus(copy.headerFacts[1].status, DetectionSeverity.ALL_CLEAR)
        copy.headerFacts[2].value.assertMessage(VirtualizationCopyKey.VALUE_COUNT, listOf(TextArg.Count(2)))
        assertStatus(copy.headerFacts[2].status, DetectionSeverity.INFO, InfoKind.SUPPORT)
        copy.headerFacts[3].value.assertMessage(VirtualizationCopyKey.VALUE_LOADED)
        assertStatus(copy.headerFacts[3].status, DetectionSeverity.ALL_CLEAR)
        assertEquals(emptyList<Any>(), copy.impactItems)
    }

    @Test
    fun `reduced clean report emits two fixed confidence impact items`() {
        val copy = mapper.map(readyReport(coverage = false))

        copy.subtitle.assertMessage(
            VirtualizationCopyKey.SUBTITLE_READY,
            listOf(TextArg.Count(0), TextArg.Count(0), TextArg.Count(0)),
        )
        copy.verdict.assertMessage(VirtualizationCopyKey.VERDICT_REDUCED)
        copy.summary.assertMessage(VirtualizationCopyKey.SUMMARY_REDUCED)
        copy.headerFacts.take(2).forEach { fact ->
            fact.value.assertMessage(VirtualizationCopyKey.VALUE_COUNT, listOf(TextArg.Count(0)))
            assertStatus(fact.status, DetectionSeverity.INFO, InfoKind.SUPPORT)
        }
        copy.headerFacts[2].value.assertMessage(VirtualizationCopyKey.VALUE_COUNT, listOf(TextArg.Count(0)))
        assertStatus(copy.headerFacts[2].status, DetectionSeverity.ALL_CLEAR)
        copy.headerFacts[3].value.assertMessage(VirtualizationCopyKey.VALUE_NOT_AVAILABLE)
        assertStatus(copy.headerFacts[3].status, DetectionSeverity.INFO, InfoKind.SUPPORT)
        assertEquals(
            listOf(
                VirtualizationCopyKey.IMPACT_REDUCED_NO_SIGNAL,
                VirtualizationCopyKey.IMPACT_REDUCED_CONFIDENCE,
            ),
            copy.impactItems.map { it.text.asMessage().key },
        )
        copy.impactItems.forEach { assertStatus(it.status, DetectionSeverity.INFO, InfoKind.SUPPORT) }
    }

    @Test
    fun `full clean report maps clear state and native loaded fact`() {
        val copy = mapper.map(readyReport())

        copy.verdict.assertMessage(VirtualizationCopyKey.VERDICT_CLEAR)
        copy.summary.assertMessage(VirtualizationCopyKey.SUMMARY_CLEAR)
        copy.headerFacts.take(2).forEach { fact ->
            fact.value.assertMessage(VirtualizationCopyKey.VALUE_COUNT, listOf(TextArg.Count(0)))
            assertStatus(fact.status, DetectionSeverity.ALL_CLEAR)
        }
        copy.headerFacts[2].value.assertMessage(VirtualizationCopyKey.VALUE_COUNT, listOf(TextArg.Count(0)))
        assertStatus(copy.headerFacts[2].status, DetectionSeverity.ALL_CLEAR)
        copy.headerFacts[3].value.assertMessage(VirtualizationCopyKey.VALUE_LOADED)
        assertStatus(copy.headerFacts[3].status, DetectionSeverity.ALL_CLEAR)
        assertEquals(emptyList<Any>(), copy.impactItems)
    }

    private fun assertCommonShell(copy: com.eltavine.duckdetector.features.virtualization.presentation.model.VirtualizationCardCopy) {
        copy.title.assertMessage(VirtualizationCopyKey.TITLE)
        val sectionTitles = listOf(
            copy.environmentTitle to VirtualizationCopyKey.SECTION_ENVIRONMENT,
            copy.runtimeTitle to VirtualizationCopyKey.SECTION_RUNTIME,
            copy.consistencyTitle to VirtualizationCopyKey.SECTION_CONSISTENCY,
            copy.honeypotTitle to VirtualizationCopyKey.SECTION_HONEYPOTS,
            copy.hostAppsTitle to VirtualizationCopyKey.SECTION_HOST_APPS,
            copy.impactTitle to VirtualizationCopyKey.SECTION_IMPACT,
            copy.methodsTitle to VirtualizationCopyKey.SECTION_METHODS,
            copy.scanTitle to VirtualizationCopyKey.SECTION_SCAN,
            copy.referencesTitle to VirtualizationCopyKey.SECTION_REFERENCES,
        )
        sectionTitles.forEach { (text, key) -> text.assertMessage(key) }
        assertReferences(copy.references)
    }

    private fun assertReferences(references: List<UiText>) {
        val expected = listOf(
            VirtualizationCopyKey.REFERENCE_AVF to "https://source.android.com/docs/core/virtualization",
            VirtualizationCopyKey.REFERENCE_EMULATOR to "https://developer.android.com/studio/run/emulator",
            VirtualizationCopyKey.REFERENCE_PROPERTY_CONTEXTS to
                "https://android.googlesource.com/platform/system/sepolicy/+/refs/heads/main/private/property_contexts",
        )
        assertEquals(expected.size, references.size)
        references.zip(expected).forEach { (text, pair) ->
            val outer = text.assertMessage(VirtualizationCopyKey.REFERENCE_LINE)
            val inner = (outer.args.single() as TextArg.Nested).text.assertMessage(pair.first)
            assertEquals(listOf(TextArg.Literal(pair.second)), inner.args)
        }
    }
}
