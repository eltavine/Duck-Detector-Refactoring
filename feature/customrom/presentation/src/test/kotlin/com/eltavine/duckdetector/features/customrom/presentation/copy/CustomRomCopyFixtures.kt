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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.customrom.domain.CustomRomFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomLabel
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodResult
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomPackageVisibility
import com.eltavine.duckdetector.features.customrom.domain.CustomRomReport
import com.eltavine.duckdetector.features.customrom.domain.CustomRomStage
import com.eltavine.duckdetector.features.customrom.presentation.CustomRomCardModelMapper
import org.junit.Assert.assertEquals

internal fun copyOf(report: CustomRomReport): CustomRomCardCopy =
    CustomRomCardModelMapper().map(report).cardCopy

internal fun CustomRomCopyKey.isPlural(): Boolean = name.startsWith("PLURAL_")

internal fun CustomRomCopyKey.resourceName(): String = "customrom_copy_${name.lowercase()}"

internal fun UiText.assertMessage(key: CustomRomCopyKey, vararg args: TextArg): UiText.Message {
    val message = this as? UiText.Message ?: throw AssertionError("Expected message $key but was $this")
    assertEquals(key, message.key)
    assertEquals(args.toList(), message.args)
    return message
}

internal fun UiText.assertPlural(key: CustomRomCopyKey, count: Long) {
    val plural = this as? UiText.Plural ?: throw AssertionError("Expected plural $key but was $this")
    assertEquals(key, plural.key)
    assertEquals(count, plural.count)
    assertEquals(listOf(TextArg.Count(count)), plural.args)
}

internal fun UiText.assertLiteral(expected: String) {
    val literal = this as? UiText.Literal ?: throw AssertionError("Expected literal '$expected' but was $this")
    assertEquals(expected, literal.value)
}

internal fun List<CustomRomRowCopy>.rowFor(key: CustomRomCopyKey): CustomRomRowCopy =
    single { row -> (row.label as? UiText.Message)?.key == key }

internal fun List<CustomRomFactCopy>.factFor(key: CustomRomCopyKey): CustomRomFactCopy =
    single { fact -> (fact.label as? UiText.Message)?.key == key }

internal fun readyReport(
    stage: CustomRomStage = CustomRomStage.READY,
    errorMessage: String? = null,
    errorMessageIsFallback: Boolean = false,
    packageVisibility: CustomRomPackageVisibility = CustomRomPackageVisibility.FULL,
    detectedRoms: List<String> = emptyList(),
    detectedRomLabels: Map<String, CustomRomLabel> = emptyMap(),
    propertyFindings: List<CustomRomFinding> = emptyList(),
    buildFindings: List<CustomRomFinding> = emptyList(),
    modificationFindings: List<CustomRomModificationFinding> = emptyList(),
    packageFindings: List<CustomRomFinding> = emptyList(),
    serviceFindings: List<CustomRomFinding> = emptyList(),
    reflectionFindings: List<CustomRomFinding> = emptyList(),
    platformFileFindings: List<CustomRomFinding> = emptyList(),
    resourceInjectionFindings: List<CustomRomFinding> = emptyList(),
    recoveryScripts: List<String> = emptyList(),
    policyFindings: List<CustomRomFinding> = emptyList(),
    overlayFindings: List<CustomRomFinding> = emptyList(),
    symbolFindings: List<CustomRomFinding> = emptyList(),
    nativeAvailable: Boolean = true,
    propertyAreaAvailable: Boolean = true,
    symbolScanAvailable: Boolean = true,
    serviceScanAvailable: Boolean = true,
    checkedPropertyCount: Int = 10,
    checkedBuildFieldCount: Int = 3,
    checkedModificationPropertyCount: Int = 18,
    checkedPackageCount: Int = 4,
    checkedServiceCount: Int = 2,
    listedServiceCount: Int = 5,
    propertyAreaContextCount: Int = 0,
    propertyAreaParseFailures: Int = 0,
    propertyAreaOverlapContexts: List<String> = emptyList(),
    propertyAreaAnomalyCount: Int = 0,
    propertyAreaItemAnomalyCount: Int = 0,
    methods: List<CustomRomMethodResult> = emptyList(),
): CustomRomReport = CustomRomReport(
    stage = stage,
    packageVisibility = packageVisibility,
    detectedRoms = detectedRoms,
    propertyFindings = propertyFindings,
    buildFindings = buildFindings,
    modificationFindings = modificationFindings,
    packageFindings = packageFindings,
    serviceFindings = serviceFindings,
    reflectionFindings = reflectionFindings,
    platformFileFindings = platformFileFindings,
    resourceInjectionFindings = resourceInjectionFindings,
    recoveryScripts = recoveryScripts,
    policyFindings = policyFindings,
    overlayFindings = overlayFindings,
    symbolFindings = symbolFindings,
    nativeAvailable = nativeAvailable,
    propertyAreaAvailable = propertyAreaAvailable,
    symbolScanAvailable = symbolScanAvailable,
    checkedPropertyCount = checkedPropertyCount,
    checkedBuildFieldCount = checkedBuildFieldCount,
    checkedModificationPropertyCount = checkedModificationPropertyCount,
    checkedPackageCount = checkedPackageCount,
    checkedServiceCount = checkedServiceCount,
    listedServiceCount = listedServiceCount,
    serviceScanAvailable = serviceScanAvailable,
    methods = methods,
    errorMessage = errorMessage,
    errorMessageIsFallback = errorMessageIsFallback,
    detectedRomLabels = detectedRomLabels,
    propertyAreaContextCount = propertyAreaContextCount,
    propertyAreaParseFailures = propertyAreaParseFailures,
    propertyAreaOverlapContexts = propertyAreaOverlapContexts,
    propertyAreaAnomalyCount = propertyAreaAnomalyCount,
    propertyAreaItemAnomalyCount = propertyAreaItemAnomalyCount,
)
