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
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesReport
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesReport as Report
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesSignalEvidence
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesSignalSemantics
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesStage
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesTypedEvidence
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue

internal fun testSignal(
    property: String = "test.property",
    description: String = "canonical description",
    value: String = "raw-value",
    category: SystemPropertyCategory = SystemPropertyCategory.SECURITY_CORE,
    severity: SystemPropertySeverity = SystemPropertySeverity.SAFE,
    source: SystemPropertySource = SystemPropertySource.REFLECTION,
    detail: String? = null,
    semantics: SystemPropertySignalSemantics = SystemPropertySignalSemantics.Literal,
): SystemPropertySignal = SystemPropertySignal(
    property = property,
    description = description,
    value = value,
    category = category,
    severity = severity,
    source = source,
    detail = detail,
    semantics = semantics,
)

internal fun testEvidence(
    signal: SystemPropertySignal,
    semantics: SystemPropertiesSignalSemantics,
): SystemPropertiesSignalEvidence = SystemPropertiesSignalEvidence(signal, semantics)

internal fun readyReport(
    propertySignals: List<SystemPropertySignal> = emptyList(),
    propAreaSignals: List<SystemPropertySignal> = emptyList(),
    infoSignals: List<SystemPropertySignal> = emptyList(),
    methods: List<com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodResult> = emptyList(),
    evidence: SystemPropertiesTypedEvidence = SystemPropertiesTypedEvidence(),
    configure: Report.() -> Report = { this },
): SystemPropertiesReport = Report.loading().copy(
    stage = SystemPropertiesStage.READY,
    propAreaAvailable = true,
    propertySignals = propertySignals,
    propAreaSignals = propAreaSignals,
    infoSignals = infoSignals,
    methods = methods,
    mappedPropertyValuesAvailable = true,
    buildPropertyConsistencyAvailable = true,
    typedEvidence = evidence,
).configure()

internal fun loadingReport(): SystemPropertiesReport = Report.loading()

internal fun failedReport(
    errorMessage: String? = "raw scan failure",
): SystemPropertiesReport = Report.failed(errorMessage ?: "placeholder").copy(errorMessage = errorMessage)

internal fun noEvidenceReport(): SystemPropertiesReport = Report.noEvidence()

internal fun scanFailedReport(): SystemPropertiesReport = Report.scanFailed()

internal fun collectKeys(copy: SystemPropertiesCardCopy): Set<CopyKey> =
    collectTexts(copy).mapNotNullTo(mutableSetOf()) { text ->
        when (text) {
            is UiText.Message -> text.key
            is UiText.Plural -> text.key
            is UiText.Literal -> null
        }
    }

internal fun collectPlurals(copy: SystemPropertiesCardCopy): List<UiText.Plural> =
    collectTexts(copy).filterIsInstance<UiText.Plural>()

internal fun UiText?.asMessage(key: SystemPropertiesCopyKey): UiText.Message {
    assertTrue("Expected message $key but was $this", this is UiText.Message)
    val message = this as UiText.Message
    assertEquals(key, message.key)
    return message
}

internal fun UiText?.asPlural(key: SystemPropertiesCopyKey): UiText.Plural {
    assertTrue("Expected plural $key but was $this", this is UiText.Plural)
    val plural = this as UiText.Plural
    assertEquals(key, plural.key)
    return plural
}

internal fun UiText?.asLiteral(expected: String? = null): String {
    assertTrue("Expected literal but was $this", this is UiText.Literal)
    val value = (this as UiText.Literal).value
    if (expected != null) assertEquals(expected, value)
    return value
}

internal fun UiText?.flatten(): List<UiText> = buildList {
    fun visit(text: UiText?) {
        if (text == null) return
        add(text)
        val args = when (text) {
            is UiText.Literal -> emptyList()
            is UiText.Message -> text.args
            is UiText.Plural -> text.args
        }
        args.filterIsInstance<TextArg.Nested>().forEach { visit(it.text) }
    }
    visit(this@flatten)
}

internal fun UiText?.keys(): List<CopyKey> = flatten().mapNotNull {
    when (it) {
        is UiText.Message -> it.key
        is UiText.Plural -> it.key
        is UiText.Literal -> null
    }
}

internal fun UiText?.rawArgs(): List<String> = flatten().flatMap { text ->
    when (text) {
        is UiText.Literal -> listOf(text.value)
        is UiText.Message -> text.args.filterIsInstance<TextArg.Literal>().map { it.value }
        is UiText.Plural -> text.args.filterIsInstance<TextArg.Literal>().map { it.value }
    }
}

private fun collectTexts(copy: SystemPropertiesCardCopy): List<UiText> = buildList {
    fun append(text: UiText?) {
        if (text == null) return
        add(text)
        val args = when (text) {
            is UiText.Literal -> emptyList()
            is UiText.Message -> text.args
            is UiText.Plural -> text.args
        }
        args.filterIsInstance<TextArg.Nested>().forEach { append(it.text) }
    }

    append(copy.title)
    append(copy.subtitle)
    append(copy.verdict)
    append(copy.summary)
    copy.headerFacts.forEach {
        append(it.label)
        append(it.value)
    }
    listOf(
        copy.coreRows, copy.bootRows, copy.buildRows, copy.sourceRows, copy.consistencyRows,
        copy.infoRows, copy.methodRows, copy.scanRows,
    ).flatten().forEach {
        append(it.label)
        append(it.value)
        append(it.detail)
    }
    copy.impactItems.forEach { append(it.text) }
    with(copy.sections) {
        listOf(
            securityRuntime, verifiedBoot, buildProfile, sourceConsistency, crossCheckRules,
            deviceInfo, impact, detectionMethods, scanSummary,
        ).forEach(::append)
    }
}
