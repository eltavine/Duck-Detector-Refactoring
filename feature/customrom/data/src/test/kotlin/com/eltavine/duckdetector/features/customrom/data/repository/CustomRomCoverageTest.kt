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

package com.eltavine.duckdetector.features.customrom.data.repository

import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodOutcome
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomPackageVisibility
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CustomRomCoverageTest {
    private fun modificationRow(errors: Int, findings: List<CustomRomModificationFinding> = emptyList()) =
        buildMethods(
            propertyFindings = emptyList(),
            buildFindings = emptyList(),
            modificationFindings = findings,
            propertyAreaAvailable = true,
            propertyAreaParseFailures = errors,
            propertyAreaOverlapContexts = if (errors > 0) listOf("u:object_r:vendor_prop:s0") else emptyList(),
            packageFindings = emptyList(),
            packageVisibility = CustomRomPackageVisibility.FULL,
            serviceFindings = emptyList(),
            listedServiceCount = 0,
            serviceScanAvailable = true,
            reflectionFindings = emptyList(),
            platformFileFindings = emptyList(),
            resourceInjectionFindings = emptyList(),
            recoveryScripts = emptyList(),
            policyFindings = emptyList(),
            overlayFindings = emptyList(),
            symbolFindings = emptyList(),
            nativeAvailable = true,
            symbolScanAvailable = true,
            checkedModificationPropertyCount = 10,
            propertyAreaContextCount = 3,
        ).single { it.label == "modificationScan" }

    @Test
    fun `partial scan is not clean and does not invent modification evidence`() {
        val partial = modificationRow(1)
        assertEquals(CustomRomMethodOutcome.SUPPORT, partial.outcome)
        assertTrue(partial.detail.orEmpty().contains("810"))
        assertEquals(CustomRomMethodOutcome.CLEAN, modificationRow(0).outcome)
    }

    @Test
    fun `confirmed modification still wins over a separate parse failure`() {
        val finding = CustomRomModificationFinding("Prop serial", "ro.secure", "Abnormal", "nonzero serial")
        val row = modificationRow(1, listOf(finding))
        assertEquals(CustomRomMethodOutcome.DETECTED, row.outcome)
        assertTrue(row.detail.orEmpty().contains("ro.secure"))
        assertTrue(row.detail.orEmpty().contains("810"))
    }
}
