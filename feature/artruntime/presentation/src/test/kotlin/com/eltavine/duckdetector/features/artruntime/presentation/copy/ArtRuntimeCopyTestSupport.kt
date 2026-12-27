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

package com.eltavine.duckdetector.features.artruntime.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeProbeKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeReport
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSeverity
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSignal
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSignalSemantics
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeStage
import org.junit.Assert.assertEquals

internal fun message(key: ArtRuntimeCopyKey, vararg args: TextArg): UiText =
    UiText.Message(key, args.toList())

internal fun counted(value: Int): TextArg = TextArg.Count(value.toLong())

internal fun raw(value: String): TextArg = TextArg.Literal(value)

internal fun assertMessage(actual: UiText?, key: ArtRuntimeCopyKey, vararg args: TextArg) {
    assertEquals("Expected message $key with ${args.toList()}", message(key, *args), actual)
}

internal fun assertPlural(
    actual: UiText?,
    key: ArtRuntimeCopyKey,
    count: Int,
    vararg args: TextArg,
) {
    assertEquals("Expected plural $key count=$count", UiText.Plural(key, count.toLong(), args.toList()), actual)
}

internal fun assertLiteral(actual: UiText?, expected: String) {
    assertEquals("Expected literal '$expected'", UiText.Literal(expected), actual)
}

internal fun assertStatus(actual: DetectorStatus, expected: DetectorStatus) {
    assertEquals("severity", expected.severity, actual.severity)
    assertEquals("infoKind", expected.infoKind, actual.infoKind)
}

internal fun cleanReport(): ArtRuntimeReport = ArtRuntimeReport(
    stage = ArtRuntimeStage.READY,
    probed = true,
    expectedMethodCount = 5,
    auditedMethodCount = 5,
    statusReadable = true,
    tracerPid = 0,
    seccompMode = 2,
    taskListReadable = true,
    totalTaskCount = 5,
    artDaemonThreadCount = 1,
)

internal fun signal(
    probe: ArtRuntimeProbeKind = ArtRuntimeProbeKind.METHOD_MODIFIERS,
    severity: ArtRuntimeSeverity = ArtRuntimeSeverity.WARNING,
    label: String = "raw-label",
    value: String = "raw-value",
    detail: String = "raw-detail",
    detailMonospace: Boolean = false,
    semantics: ArtRuntimeSignalSemantics? = null,
): ArtRuntimeSignal = ArtRuntimeSignal(
    id = "test-signal",
    probe = probe,
    label = label,
    value = value,
    severity = severity,
    detail = detail,
    detailMonospace = detailMonospace,
    semantics = semantics,
)
