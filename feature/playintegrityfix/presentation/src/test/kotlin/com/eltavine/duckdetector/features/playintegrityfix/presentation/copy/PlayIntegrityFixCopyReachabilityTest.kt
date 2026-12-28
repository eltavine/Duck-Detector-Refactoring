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

package com.eltavine.duckdetector.features.playintegrityfix.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixGroup
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixMethodKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixPropertyCategory
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixReport
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalDetailKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalLabel
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalSeverity
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSource
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSourceReading
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixTraceLabel
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixValueKind
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixCardCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PlayIntegrityFixCopyReachabilityTest {

    @Test
    fun `every declared copy key is emitted by at least one report branch`() {
        val reports = listOf(
            loadingReport(),
            failedReport(null),
            failedReport("raw native error\nstack"),
            PlayIntegrityFixReport.scanFailed(),
            cleanAvailableReport(),
            coverageReport(),
            warningOnlyReport(),
            cleanUnavailableReport(),
        )
        val reachable = mutableSetOf<PlayIntegrityFixCopyKey>()
        reports.forEach { report -> report.cardCopy().allTexts().forEach { collectKeys(it, reachable) } }
        val missing = PlayIntegrityFixCopyKey.entries.toSet() - reachable
        assertTrue("Copy keys without a mapper producer: $missing", missing.isEmpty())
        assertEquals(PlayIntegrityFixCopyKey.entries.toSet(), reachable)
    }

    @Test
    fun `coverage report exercises every typed signal value`() {
        val report = coverageReport()
        val propertyKinds = report.propertySignals.map { it.labelKind }.toSet()
        val valueKinds = report.propertySignals.map { it.valueKind }.toSet()
        val categories = report.propertySignals.map { it.category }.toSet()
        val sources = report.propertySignals.map { it.source }.toSet()
        val detailKinds = report.propertySignals.map { it.detailKind }.toSet()
        assertEquals(PlayIntegrityFixSignalLabel.entries.toSet(), propertyKinds)
        assertEquals(PlayIntegrityFixValueKind.entries.toSet(), valueKinds)
        assertEquals(PlayIntegrityFixPropertyCategory.entries.toSet(), categories)
        assertEquals(PlayIntegrityFixSource.entries.toSet(), sources)
        assertEquals(PlayIntegrityFixSignalDetailKind.entries.toSet(), detailKinds)
        assertEquals(PlayIntegrityFixMethodKind.entries.toList(), report.methods.map { it.kind })
    }

    @Test
    fun `coverage report exercises every typed native trace label`() {
        val report = coverageReport()

        assertEquals(PlayIntegrityFixTraceLabel.entries.toSet(), report.nativeSignals.map { it.traceLabelKind }.toSet())
        assertEquals(report.nativeSignals.size, report.nativeSignals.map { it.id }.toSet().size)
    }

    private fun cleanAvailableReport() = readyReport(
        checkedPropertyCount = 9,
        reflectionHitCount = 2,
        getpropHitCount = 3,
        jvmHitCount = 1,
        nativePropertyHitCount = 0,
        nativeTraceCount = 0,
        nativeAvailable = true,
        methods = allMethodKinds(),
    )

    private fun cleanUnavailableReport() = readyReport(
        checkedPropertyCount = 2,
        nativeAvailable = false,
        methods = allMethodKinds(),
    )

    private fun warningOnlyReport() = readyReport(
        propertySignals = listOf(signal(severity = PlayIntegrityFixSignalSeverity.WARNING)),
        checkedPropertyCount = 1,
        nativeAvailable = true,
    )

    private fun coverageReport(): com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixReport {
        val valueKinds = listOf(
            PlayIntegrityFixValueKind.RAW,
            PlayIntegrityFixValueKind.SET,
            PlayIntegrityFixValueKind.MISMATCH,
            PlayIntegrityFixValueKind.DANGER,
            PlayIntegrityFixValueKind.REVIEW,
        )
        val signals = PlayIntegrityFixSignalLabel.entries.mapIndexed { index, labelKind ->
            val hasSourceReadings = index == 1
            signal(
                id = "signal-$index",
                label = "legacy label $index",
                value = "raw badge $index\nwith newline",
                group = PlayIntegrityFixGroup.PROPERTIES,
                category = PlayIntegrityFixPropertyCategory.entries[index % PlayIntegrityFixPropertyCategory.entries.size],
                severity = if (index == PlayIntegrityFixSignalLabel.entries.lastIndex) {
                    PlayIntegrityFixSignalSeverity.WARNING
                } else {
                    PlayIntegrityFixSignalSeverity.DANGER
                },
                source = PlayIntegrityFixSource.entries[index % PlayIntegrityFixSource.entries.size],
                detail = "raw legacy detail $index",
                detailMonospace = index % 2 == 0,
                labelKind = labelKind,
                valueKind = valueKinds[index % valueKinds.size],
                detailKind = when (index) {
                    0 -> PlayIntegrityFixSignalDetailKind.PROPERTY
                    1 -> PlayIntegrityFixSignalDetailKind.SOURCE_VALUES
                    else -> PlayIntegrityFixSignalDetailKind.RAW
                },
                propertyName = when (index) {
                    0 -> "ro.product.model"
                    1 -> "ro.product.device"
                    else -> null
                },
                rawValue = if (index == 0) "Pixel raw\nvalue" else null,
                nonEmptySourceCount = if (index == 0) 2 else 0,
                sourceReadings = if (hasSourceReadings) {
                    PlayIntegrityFixSource.entries.map { source ->
                        PlayIntegrityFixSourceReading(source = source, value = "raw reading for ${source.name}\n")
                    }
                } else {
                    emptyList()
                },
            )
        }
        return readyReport(
            propertySignals = signals,
            consistencySignals = listOf(
                signal(
                    id = "consistency-0",
                    label = "raw consistency label",
                    value = "Mismatch raw canonical",
                    group = PlayIntegrityFixGroup.CONSISTENCY,
                    severity = PlayIntegrityFixSignalSeverity.WARNING,
                    source = PlayIntegrityFixSource.NATIVE_LIBC,
                    valueKind = PlayIntegrityFixValueKind.MISMATCH,
                    mismatchLabelKind = PlayIntegrityFixSignalLabel.GMS_SPOOF,
                    detail = "raw consistency detail",
                    detailMonospace = true,
                ),
            ),
            nativeSignals = PlayIntegrityFixTraceLabel.entries.mapIndexed { index, traceLabel ->
                signal(
                    id = "native-$index",
                    label = "native raw label $index",
                    value = "Danger raw canonical",
                    group = PlayIntegrityFixGroup.NATIVE,
                    severity = PlayIntegrityFixSignalSeverity.DANGER,
                    source = PlayIntegrityFixSource.NATIVE_MAPS,
                    valueKind = PlayIntegrityFixValueKind.DANGER,
                    detail = "/data/local/tmp/libproduct-$index.so",
                    detailMonospace = true,
                    traceLabelKind = traceLabel,
                )
            },
            checkedPropertyCount = 6,
            reflectionHitCount = 2,
            getpropHitCount = 1,
            jvmHitCount = 1,
            nativePropertyHitCount = 1,
            nativeTraceCount = PlayIntegrityFixTraceLabel.entries.size,
            nativeAvailable = true,
            methods = allMethodKinds(),
        )
    }

    private fun allMethodKinds() = PlayIntegrityFixMethodKind.entries.map { kind -> method(kind = kind) }

    private fun collectKeys(text: UiText, keys: MutableSet<PlayIntegrityFixCopyKey>) {
        when (text) {
            is UiText.Literal -> Unit
            is UiText.Message -> {
                keys += text.key as PlayIntegrityFixCopyKey
                text.args.forEach { collectArgKeys(it, keys) }
            }

            is UiText.Plural -> {
                keys += text.key as PlayIntegrityFixCopyKey
                text.args.forEach { collectArgKeys(it, keys) }
            }
        }
    }

    private fun collectArgKeys(arg: TextArg, keys: MutableSet<PlayIntegrityFixCopyKey>) {
        when (arg) {
            is TextArg.Count -> Unit
            is TextArg.Literal -> Unit
            is TextArg.Nested -> collectKeys(arg.text, keys)
        }
    }

    private fun PlayIntegrityFixCardCopy.allTexts(): List<UiText> {
        return buildList {
            addAll(
                listOf(
                    title,
                    subtitle,
                    verdict,
                    summary,
                    spoofPropertiesSectionTitle,
                    consistencySectionTitle,
                    runtimeTracesSectionTitle,
                    impactSectionTitle,
                    methodSectionTitle,
                    scanSummarySectionTitle,
                ),
            )
            headerFacts.forEach { fact ->
                add(fact.label)
                add(fact.value)
            }
            (propertyRows + consistencyRows + nativeRows + methodRows + scanRows).forEach { row ->
                add(row.label)
                add(row.value)
                addAll(row.detail)
            }
            impactItems.forEach { impact -> add(impact.text) }
        }
    }
}
