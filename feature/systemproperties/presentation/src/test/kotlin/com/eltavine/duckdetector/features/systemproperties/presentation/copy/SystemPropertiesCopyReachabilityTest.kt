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
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics as SharedSemantics
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.features.systemproperties.domain.PropertyAreaMtime
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildComparisonEvidence
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildConstantId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildPropertyEvidence
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesInfoLabel
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodOutcome
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodResult
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodSemantics
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesReport
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesRuleId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesSignalSemantics
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesTypedEvidence
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemPropertiesCopyReachabilityTest {
    private val mapper = SystemPropertiesCardCopyMapper()

    @Test
    fun everyCopyKeyIsReachableFromAProducedReport() {
        val reached = mutableSetOf<CopyKey>()
        fun collect(report: SystemPropertiesReport) {
            reached += collectKeys(mapper.map(report))
        }
        collect(allStateReport())
        collect(loadingReport())
        collect(failedReport(null))
        collect(failedReport("explicit failure"))
        collect(noEvidenceReport())
        collect(scanFailedReport())
        collect(readyReport())
        collect(
            readyReport(
                propertySignals = listOf(
                    testSignal(
                        property = "ro.warning",
                        severity = SystemPropertySeverity.WARNING,
                        category = SystemPropertyCategory.SOURCE_CONSISTENCY,
                    ),
                    testSignal(
                        property = "ro.cross",
                        severity = SystemPropertySeverity.WARNING,
                        category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                    ),
                ),
                propAreaSignals = listOf(
                    testSignal(
                        property = "prop_area hole: warning",
                        category = SystemPropertyCategory.SECURITY_CORE,
                        severity = SystemPropertySeverity.WARNING,
                    ),
                ),
            ).copy(propAreaHoleCount = 1, propAreaContextCount = 3)
        )
        collect(readyReport().copy(propAreaAvailable = false, propAreaParseFailures = 2, propAreaHoleCount = 0))
        collect(
            readyReport().copy(
                propAreaAvailable = false,
                propertyAreaMtimes = listOf(PropertyAreaMtime.StatFailed("ctx.stat", "EACCES")),
            )
        )
        collect(
            readyReport().copy(
                propertyAreaMtimes = listOf(
                    PropertyAreaMtime.Recorded("ctx.recorded", 1_700_000_000, 7),
                ),
            )
        )
        val missing = SystemPropertiesCopyKey.entries.toSet() - reached
        assertTrue("Unreachable copy keys: $missing", missing.isEmpty())
        assertEquals(SystemPropertiesCopyKey.entries.size, reached.size)
    }
}
