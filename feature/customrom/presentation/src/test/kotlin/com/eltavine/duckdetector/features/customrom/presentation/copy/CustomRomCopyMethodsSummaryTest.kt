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

package com.eltavine.duckdetector.features.customrom.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodKind
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodOutcome
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodResult
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodSummary
import org.junit.Assert.assertEquals
import org.junit.Test

class CustomRomCopyMethodsSummaryTest {
    private val support = DetectorStatus.info(InfoKind.SUPPORT)
    private val clear = DetectorStatus.allClear()
    private val warning = DetectorStatus.warning()

    private fun method(
        kind: CustomRomMethodKind?,
        summaryCopy: CustomRomMethodSummary?,
        outcome: CustomRomMethodOutcome = CustomRomMethodOutcome.CLEAN,
        label: String = "canonicalLabel",
        summary: String = "canonical summary",
        detail: String? = null,
    ): CustomRomMethodResult = CustomRomMethodResult(
        label = label,
        summary = summary,
        outcome = outcome,
        detail = detail,
        kind = kind,
        summaryCopy = summaryCopy,
    )

    private fun rowsFor(vararg methods: CustomRomMethodResult): List<CustomRomRowCopy> =
        copyOf(readyReport(methods = methods.toList())).methodRows

    @Test
    fun everyTypedSummaryMapsToFixedMessagesOrPluralsWithOutcomeStatus() {
        val cases = listOf(
            Case(CustomRomMethodKind.PROPERTY_SCAN, CustomRomMethodSummary.Clean, CustomRomMethodOutcome.CLEAN, clear, CustomRomCopyKey.LABEL_METHOD_PROPERTY_SCAN, valueKey = CustomRomCopyKey.VALUE_CLEAN),
            Case(CustomRomMethodKind.BUILD_FIELD_SCAN, CustomRomMethodSummary.HitCount(2), CustomRomMethodOutcome.DETECTED, warning, CustomRomCopyKey.LABEL_METHOD_BUILD_FIELD_SCAN, plural = CustomRomCopyKey.PLURAL_METHOD_HITS to 2L),
            Case(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.SignalCount(3), CustomRomMethodOutcome.DETECTED, warning, CustomRomCopyKey.LABEL_METHOD_MODIFICATION_SCAN, plural = CustomRomCopyKey.PLURAL_METHOD_SIGNALS to 3L),
            Case(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.LayoutError, CustomRomMethodOutcome.SUPPORT, support, CustomRomCopyKey.LABEL_METHOD_MODIFICATION_SCAN, valueKey = CustomRomCopyKey.VALUE_LAYOUT_ERROR),
            Case(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.PartialCoverage, CustomRomMethodOutcome.SUPPORT, support, CustomRomCopyKey.LABEL_METHOD_MODIFICATION_SCAN, valueKey = CustomRomCopyKey.VALUE_PARTIAL_COVERAGE),
            Case(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.Unavailable, CustomRomMethodOutcome.SUPPORT, support, CustomRomCopyKey.LABEL_METHOD_MODIFICATION_SCAN, valueKey = CustomRomCopyKey.VALUE_UNAVAILABLE),
            Case(CustomRomMethodKind.PACKAGE_SCAN, CustomRomMethodSummary.PackageCount(4), CustomRomMethodOutcome.DETECTED, warning, CustomRomCopyKey.LABEL_METHOD_PACKAGE_SCAN, plural = CustomRomCopyKey.PLURAL_METHOD_PACKAGES to 4L),
            Case(CustomRomMethodKind.PACKAGE_SCAN, CustomRomMethodSummary.Scoped, CustomRomMethodOutcome.SUPPORT, support, CustomRomCopyKey.LABEL_METHOD_PACKAGE_SCAN, valueKey = CustomRomCopyKey.VALUE_SCOPED),
            Case(CustomRomMethodKind.PACKAGE_SCAN, CustomRomMethodSummary.Unavailable, CustomRomMethodOutcome.SUPPORT, support, CustomRomCopyKey.LABEL_METHOD_PACKAGE_SCAN, valueKey = CustomRomCopyKey.VALUE_UNAVAILABLE),
            Case(CustomRomMethodKind.SERVICE_SCAN, CustomRomMethodSummary.ServiceCount(4), CustomRomMethodOutcome.DETECTED, warning, CustomRomCopyKey.LABEL_METHOD_SERVICE_SCAN, plural = CustomRomCopyKey.PLURAL_METHOD_SERVICES to 4L),
            Case(CustomRomMethodKind.REFLECTION_SCAN, CustomRomMethodSummary.ConstantsFound, CustomRomMethodOutcome.DETECTED, warning, CustomRomCopyKey.LABEL_METHOD_REFLECTION_SCAN, valueKey = CustomRomCopyKey.VALUE_CONSTANTS_FOUND),
            Case(CustomRomMethodKind.MAPS_INJECTION, CustomRomMethodSummary.TraceCount(2), CustomRomMethodOutcome.DETECTED, warning, CustomRomCopyKey.LABEL_METHOD_MAPS_INJECTION, plural = CustomRomCopyKey.PLURAL_METHOD_TRACES to 2L),
            Case(CustomRomMethodKind.NATIVE_FILES, CustomRomMethodSummary.Clean, CustomRomMethodOutcome.CLEAN, clear, CustomRomCopyKey.LABEL_METHOD_NATIVE_FILES, valueKey = CustomRomCopyKey.VALUE_CLEAN),
            Case(CustomRomMethodKind.NATIVE_POLICY, CustomRomMethodSummary.HitCount(1), CustomRomMethodOutcome.DETECTED, warning, CustomRomCopyKey.LABEL_METHOD_NATIVE_POLICY, plural = CustomRomCopyKey.PLURAL_METHOD_HITS to 1L),
            Case(CustomRomMethodKind.NATIVE_SYMBOLS, CustomRomMethodSummary.Unsupported, CustomRomMethodOutcome.SUPPORT, support, CustomRomCopyKey.LABEL_METHOD_NATIVE_SYMBOLS, valueKey = CustomRomCopyKey.VALUE_UNSUPPORTED),
            Case(CustomRomMethodKind.NATIVE_SYMBOLS, CustomRomMethodSummary.Clean, CustomRomMethodOutcome.CLEAN, clear, CustomRomCopyKey.LABEL_METHOD_NATIVE_SYMBOLS, valueKey = CustomRomCopyKey.VALUE_CLEAN),
            Case(CustomRomMethodKind.NATIVE_LIBRARY, CustomRomMethodSummary.Loaded, CustomRomMethodOutcome.CLEAN, clear, CustomRomCopyKey.LABEL_METHOD_NATIVE_LIBRARY, valueKey = CustomRomCopyKey.VALUE_LOADED),
            Case(CustomRomMethodKind.NATIVE_LIBRARY, CustomRomMethodSummary.Unavailable, CustomRomMethodOutcome.SUPPORT, support, CustomRomCopyKey.LABEL_METHOD_NATIVE_LIBRARY, valueKey = CustomRomCopyKey.VALUE_UNAVAILABLE),
        )
        val rows = rowsFor(*cases.map { case -> method(case.kind, case.summary, case.outcome) }.toTypedArray())
        assertEquals(cases.size, rows.size)
        cases.forEachIndexed { index, case ->
            val row = rows[index]
            row.label.assertMessage(case.labelKey)
            row.status.let { assertEquals("status of ${case.labelKey}", case.status, it) }
            if (case.valueKey != null) {
                row.value.assertMessage(case.valueKey)
            } else {
                val (pluralKey, count) = case.plural!!
                row.value.assertPlural(pluralKey, count)
            }
        }
        assertEquals(11, cases.map { it.labelKey }.toSet().size)
        assertEquals(5, rows.mapNotNull { (it.value as? UiText.Plural)?.key }.toSet().size)
    }

    @Test
    fun rawSummaryWithoutTypedClassificationFallsBackToLiteralTextOnly() {
        val untyped = method(
            kind = null,
            summaryCopy = CustomRomMethodSummary.HitCount(9),
            outcome = CustomRomMethodOutcome.DETECTED,
            label = "legacyLabel",
            summary = "9 raw hit(s)",
            detail = "raw detail <b>",
        )
        val row = rowsFor(untyped).single()
        row.label.assertLiteral("legacyLabel")
        row.value.assertLiteral("9 raw hit(s)")
        assertEquals(listOf<UiText>(literal("raw detail <b>")), row.detail)
        assertEquals(warning, row.status)
        assertEquals(true, row.detailMonospace)

        val localizable = method(
            kind = CustomRomMethodKind.PROPERTY_SCAN,
            summaryCopy = CustomRomMethodSummary.HitCount(2),
            outcome = CustomRomMethodOutcome.DETECTED,
            label = "legacyPropertyLabel",
            summary = "2 hit(s)",
        )
        copyOf(readyReport(methods = listOf(localizable))).methodRows.single().apply {
            label.assertMessage(CustomRomCopyKey.LABEL_METHOD_PROPERTY_SCAN)
            value.assertPlural(CustomRomCopyKey.PLURAL_METHOD_HITS, 2)
        }
    }

    @Test
    fun typedKindWithMissingSummaryCopyKeepsCanonicalSummaryLiteral() {
        val method = method(
            kind = CustomRomMethodKind.REFLECTION_SCAN,
            summaryCopy = null,
            outcome = CustomRomMethodOutcome.DETECTED,
            summary = "legacy constant summary",
        )
        val row = rowsFor(method).single()
        row.label.assertMessage(CustomRomCopyKey.LABEL_METHOD_REFLECTION_SCAN)
        row.value.assertLiteral("legacy constant summary")
        assertEquals(warning, row.status)
        assertEquals(null, row.detail)
        assertEquals(true, row.detailMonospace)
    }

    private data class Case(
        val kind: CustomRomMethodKind,
        val summary: CustomRomMethodSummary,
        val outcome: CustomRomMethodOutcome,
        val status: DetectorStatus,
        val labelKey: CustomRomCopyKey,
        val valueKey: CustomRomCopyKey? = null,
        val plural: Pair<CustomRomCopyKey, Long>? = null,
    )
}
