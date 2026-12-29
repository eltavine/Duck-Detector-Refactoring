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

package com.eltavine.duckdetector.features.systemproperties.presentation.copy

import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertyCategory
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySeverity
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.systemproperties.domain.PropertyAreaMtime
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildComparisonEvidence
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildPropertyEvidence
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesInfoLabel
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodOutcome
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodResult
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodSemantics
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesRuleId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesSignalSemantics
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesStage
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesTypedEvidence
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyKey as Key
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemPropertiesCopyMethodSignalTest {
    private val mapper = SystemPropertiesCardCopyMapper()

    @Test
    fun propAreaRowsUseTypedHoleCountsAndRawFindingText() {
        val holeSignal = testSignal(
            property = "prop_area hole: u:object_r:build_prop:s0",
            value = "2 hole(s)",
            category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
            severity = SystemPropertySeverity.DANGER,
            source = SystemPropertySource.NATIVE_LIBC,
        )
        val holeCopy = mapper.map(
            readyReport(
                propAreaSignals = listOf(holeSignal),
                evidence = SystemPropertiesTypedEvidence(
                    propAreaSignals = listOf(
                        testEvidence(
                            holeSignal,
                            SystemPropertiesSignalSemantics.PropArea("u:object_r:build_prop:s0", 2, null),
                        ),
                    ),
                ),
            ),
        ).consistencyRows.single()
        holeCopy.label.asLiteral("prop_area hole: u:object_r:build_prop:s0")
        val value = holeCopy.value.asPlural(Key.PROP_AREA_VALUE_HOLES)
        assertEquals(2L, value.count)
        assertEquals(2L, (value.args.single() as TextArg.Count).value)
        holeCopy.detail.keys().let {
            assertTrue(it.containsAll(listOf(
                Key.PROP_AREA_RESIDUE_DESCRIPTION, Key.PROP_AREA_DETAIL, Key.PROP_AREA_FOUND_HOLE,
                Key.SOURCE_LABEL_NATIVE_LIBC,
            )))
        }
        assertTrue(holeCopy.detail.rawArgs().contains("u:object_r:build_prop:s0"))

        val metadataSignal = testSignal(
            property = "prop_area metadata: ctx.meta",
            value = "Metadata differs",
            category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
            severity = SystemPropertySeverity.WARNING,
        )
        val metadataCopy = mapper.map(
            readyReport(
                propAreaSignals = listOf(metadataSignal),
                evidence = SystemPropertiesTypedEvidence(
                    propAreaSignals = listOf(
                        testEvidence(
                            metadataSignal,
                            SystemPropertiesSignalSemantics.PropArea("ctx.meta", 0, "raw finding text"),
                        ),
                    ),
                ),
            ),
        ).consistencyRows.single()
        metadataCopy.value.asMessage(Key.VALUE_METADATA_DIFFERS)
        metadataCopy.detail.keys().let {
            assertTrue(it.containsAll(listOf(Key.PROP_AREA_METADATA_DESCRIPTION, Key.PROP_AREA_DETAIL)))
            assertFalse(it.contains(Key.PROP_AREA_FOUND_HOLE))
        }
        assertTrue(metadataCopy.detail.rawArgs().contains("raw finding text"))
    }

    @Test
    fun typedMethodsAndMtimesUsePluralCountsAndKeepStatusFromOutcome() {
        val methods = listOf(
            SystemPropertiesMethodResult(
                label = "raw",
                summary = "raw",
                outcome = SystemPropertiesMethodOutcome.CLEAN,
                detail = "raw",
                semantics = SystemPropertiesMethodSemantics.PropAreaLayout(
                    available = true,
                    contextCount = 9,
                    holeCount = 0,
                    parseFailures = 1,
                    reviewCount = 0,
                    overlapContexts = emptyList(),
                    hasDanger = false,
                ),
            ),
            SystemPropertiesMethodResult(
                label = "raw",
                summary = "raw",
                outcome = SystemPropertiesMethodOutcome.SUPPORT,
                detail = "raw",
                semantics = SystemPropertiesMethodSemantics.SourceConsistency(
                    dangerCount = 0,
                    signalCount = 2,
                    anyReadSource = false,
                ),
            ),
            SystemPropertiesMethodResult(
                label = "raw",
                summary = "raw",
                outcome = SystemPropertiesMethodOutcome.CLEAN,
                detail = "raw",
                semantics = SystemPropertiesMethodSemantics.BuildConstants(
                    dangerCount = 0,
                    warningCount = 0,
                    signalCount = 0,
                ),
            ),
            SystemPropertiesMethodResult(
                label = "raw",
                summary = "raw",
                outcome = SystemPropertiesMethodOutcome.DANGER,
                detail = "raw",
                semantics = SystemPropertiesMethodSemantics.MappedPropertyValues(
                    mismatchCount = 1,
                    checkedCount = 2,
                    areaCount = 3,
                ),
            ),
        )
        val rows = mapper.map(
            readyReport(
                methods = methods,
                configure = {
                    copy(
                        propertyAreaMtimes = listOf(
                            PropertyAreaMtime.Recorded("ctx.recorded", 0, 0),
                            PropertyAreaMtime.StatFailed("ctx.denied", "EACCES"),
                        ),
                    )
                },
            ),
        ).methodRows
        assertEquals(5, rows.size)

        rows[0].label.asMessage(Key.METHOD_PROP_AREA_LAYOUT)
        rows[0].value.asMessage(Key.VALUE_PARTIAL_COVERAGE)
        val scanned = rows[0].detail.asPlural(Key.METHOD_PROP_AREA_SCANNED)
        assertEquals(9L, scanned.count)
        assertEquals(listOf(9L, 1L), scanned.args.map { (it as TextArg.Count).value })
        assertEquals(DetectionSeverity.ALL_CLEAR, rows[0].status.severity)

        rows[1].label.asMessage(Key.METHOD_SOURCE_CONSISTENCY)
        val mismatches = rows[1].value.asPlural(Key.METHOD_MISMATCH)
        assertEquals(2L, mismatches.count)
        rows[1].detail.asMessage(Key.METHOD_DETAIL_SOURCE)
        assertEquals(DetectionSeverity.INFO, rows[1].status.severity)
        assertEquals(InfoKind.SUPPORT, rows[1].status.infoKind)

        rows[2].label.asMessage(Key.METHOD_BUILD_CONSTANTS)
        rows[2].value.asMessage(Key.VALUE_UNAVAILABLE)
        rows[2].detail.asMessage(Key.METHOD_DETAIL_BUILD)

        rows[3].label.asMessage(Key.METHOD_MAPPED_PROPERTY_VALUES)
        assertEquals(1L, rows[3].value.asPlural(Key.METHOD_MISMATCH).count)
        val mappedDetail = rows[3].detail.asPlural(Key.METHOD_MAPPED_DETAIL)
        assertEquals(3L, mappedDetail.count)
        assertEquals(3L, (mappedDetail.args.single() as TextArg.Count).value)
        assertEquals(DetectionSeverity.DANGER, rows[3].status.severity)

        val mtime = rows[4]
        mtime.label.asMessage(Key.METHOD_PROPERTY_AREA_MTIMES)
        val partial = mtime.value.asMessage(Key.MTIME_VALUE_PARTIAL)
        assertEquals(listOf(1L, 2L), partial.args.map { (it as TextArg.Count).value })
        mtime.detail.keys().let {
            assertTrue(it.containsAll(listOf(
                Key.SHARED_SOURCE_MISMATCH_OBSERVATION, Key.MTIME_NOTE, Key.MTIME_LSTAT_FAILED,
            )))
        }
        assertTrue(mtime.detail.rawArgs().containsAll(listOf("ctx.recorded", "1970-01-01T00:00:00Z", "ctx.denied", "EACCES")))
        assertEquals(DetectionSeverity.INFO, mtime.status.severity)
        assertEquals(InfoKind.SUPPORT, mtime.status.infoKind)

        val allRecorded = mapper.map(
            readyReport(
                configure = {
                    copy(propertyAreaMtimes = listOf(PropertyAreaMtime.Recorded("ctx.a", 0, 0), PropertyAreaMtime.Recorded("ctx.b", 1, 0)))
                },
            ),
        ).methodRows.single()
        val allValue = allRecorded.value.asMessage(Key.MTIME_VALUE_ALL)
        assertEquals(2L, (allValue.args.single() as TextArg.Count).value)
    }

    @Test
    fun methodsWithoutTypedSemanticsKeepCanonicalLabelSummaryAndDetailVerbatim() {
        val report = readyReport(
            methods = listOf(
                SystemPropertiesMethodResult(
                    label = "opaque label",
                    summary = "opaque summary",
                    outcome = SystemPropertiesMethodOutcome.WARNING,
                    detail = "opaque detail",
                ),
            ),
        )
        val row = mapper.map(report).methodRows.single()
        row.label.asLiteral("opaque label")
        row.value.asLiteral("opaque summary")
        row.detail.asLiteral("opaque detail")
        assertEquals(DetectionSeverity.WARNING, row.status.severity)
    }
}
