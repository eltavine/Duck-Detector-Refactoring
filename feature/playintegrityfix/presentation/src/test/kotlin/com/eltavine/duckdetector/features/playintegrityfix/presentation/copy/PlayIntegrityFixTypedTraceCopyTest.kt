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
import com.eltavine.duckdetector.core.report.DetectorReport
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixFailureKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixGroup
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixPropertyCategory
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixReport
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignal
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalSeverity
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSource
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixStage
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixTraceLabel
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixValueKind
import com.eltavine.duckdetector.features.playintegrityfix.presentation.PlayIntegrityFixCardModelMapper
import com.eltavine.duckdetector.features.playintegrityfix.presentation.toDetectorReport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PlayIntegrityFixTypedTraceCopyTest {
    private val mapper = PlayIntegrityFixCardModelMapper()

    @Test
    fun `known native trace labels localize while raw maps details stay literal`() {
        val signals = nativeTraceSignals()
        val model = mapper.map(readyReport(nativeSignals = signals, nativeTraceCount = signals.size))

        assertEquals(3, model.copy.nativeRows.size)
        signals.forEach { signal ->
            val kind = requireNotNull(signal.traceLabelKind)
            val key = traceKey(kind)
            val row = model.copy.nativeRows.single { it.label.messageKey() == key }
            assertEquals(UiText.Message(key), row.label)
            assertEquals(
                UiText.Message(
                    PlayIntegrityFixCopyKey.DETAIL_SOURCE,
                    listOf(TextArg.Nested(UiText.Message(PlayIntegrityFixCopyKey.SOURCE_NATIVE_MAPS))),
                ),
                row.detail.first(),
            )
            assertEquals(UiText.Literal(signal.detail), row.detail[1])
            assertEquals(signal.detail, (row.detail[1] as UiText.Literal).value)
            assertTrue(row.detailMonospace)

            val canonical = model.nativeRows.single { it.label == signal.label }
            assertEquals(signal.label, canonical.label)
            assertEquals("Source: Native maps\n${signal.detail}", canonical.detail)
        }
    }

    @Test
    fun `unknown raw native trace keeps literal label and raw maps detail beside localized traces`() {
        val rawLabel = "Vendor subsystem trace — 保留原文"
        val rawDetail = "7f90-7fa0 r--p /vendor/lib64/libvendor-policy.so\nmaps 原始证据行"
        val signals = listOf(
            nativeSignal(
                id = "native_0",
                label = "Keystore-associated PIF trace",
                kind = PlayIntegrityFixTraceLabel.KEYSTORE_ASSOCIATED_PIF,
                detail = "7f00-7f10 r-xp /system/lib64/libkeystore.so",
                severity = PlayIntegrityFixSignalSeverity.DANGER,
            ),
            signal(
                id = "native_1",
                label = rawLabel,
                value = "Review",
                group = PlayIntegrityFixGroup.NATIVE,
                category = PlayIntegrityFixPropertyCategory.RUNTIME,
                severity = PlayIntegrityFixSignalSeverity.WARNING,
                source = PlayIntegrityFixSource.NATIVE_MAPS,
                detail = rawDetail,
                detailMonospace = true,
                traceLabelKind = null,
                valueKind = PlayIntegrityFixValueKind.REVIEW,
            ),
        )
        val model = mapper.map(readyReport(nativeSignals = signals, nativeTraceCount = signals.size))

        val rawRow = model.copy.nativeRows.single { it.label == UiText.Literal(rawLabel) }
        assertEquals(UiText.Literal(rawLabel), rawRow.label)
        assertEquals(UiText.Literal(rawDetail), rawRow.detail[1])
        assertEquals(
            "Source: Native maps\n$rawDetail",
            model.nativeRows.single { it.label == rawLabel }.detail,
        )
        assertTrue(
            model.copy.nativeRows.any {
                it.label.messageKey() == PlayIntegrityFixCopyKey.LABEL_TRACE_KEYSTORE_ASSOCIATED_PIF
            },
        )
        assertEquals(
            listOf(
                PlayIntegrityFixCopyKey.LABEL_TRACE_KEYSTORE_ASSOCIATED_PIF,
            ),
            model.copy.nativeRows.mapNotNull { (it.label as? UiText.Message)?.key as? PlayIntegrityFixCopyKey },
        )
    }

    @Test
    fun `typed trace kinds leave canonical card fields and English export unchanged`() {
        val typedSignals = nativeTraceSignals()
        val legacySignals = typedSignals.map { it.copy(traceLabelKind = null) }
        val typedModel = mapper.map(readyReport(nativeSignals = typedSignals, nativeTraceCount = 3))
        val legacyModel = mapper.map(readyReport(nativeSignals = legacySignals, nativeTraceCount = 3))

        assertEquals(legacyModel.copy(copy = typedModel.copy), typedModel)
        assertEquals(
            legacyModel.toDetectorReport().canonicalSnapshot(),
            typedModel.toDetectorReport().canonicalSnapshot(),
        )

        val export = typedModel.toDetectorReport()
        val nativeRows = export.blocks.filterIsInstance<ReportBlock.Rows>().single { it.title == "Native" }
        typedSignals.forEach { signal ->
            val row = nativeRows.rows.single { it.label == signal.label }
            assertEquals("Source: Native maps\n${signal.detail}", row.detail)
        }
        assertEquals(
            setOf(
                PlayIntegrityFixCopyKey.LABEL_TRACE_KEYSTORE_ASSOCIATED_PIF,
                PlayIntegrityFixCopyKey.LABEL_TRACE_PIXEL_PROPS_RUNTIME,
                PlayIntegrityFixCopyKey.LABEL_TRACE_PIF_RUNTIME,
            ),
            typedModel.copy.nativeRows.map { it.label.messageKey() }.toSet(),
        )
    }

    @Test
    fun `scan failure without a throwable message localizes copy but keeps the canonical English report`() {
        val report = PlayIntegrityFixReport.scanFailed()
        assertEquals(PlayIntegrityFixStage.FAILED, report.stage)
        assertFalse(report.nativeAvailable)
        assertEquals(PlayIntegrityFixFailureKind.SCAN_FAILED, report.failureKind)
        assertEquals("Play Integrity Fix scan failed.", report.errorMessage)

        val typedModel = mapper.map(report)
        val legacyModel = mapper.map(failedReport("Play Integrity Fix scan failed."))
        assertEquals("Play Integrity Fix scan failed.", typedModel.summary)
        assertEquals(legacyModel.copy(copy = typedModel.copy), typedModel)
        assertEquals(
            legacyModel.toDetectorReport().canonicalSnapshot(),
            typedModel.toDetectorReport().canonicalSnapshot(),
        )
        assertTrue(typedModel.toDetectorReport().canonicalSnapshot().any { it.contains("Play Integrity Fix scan failed.") })
        assertMessage(typedModel.copy.summary, PlayIntegrityFixCopyKey.SUMMARY_FAILED)
        assertMessage(typedModel.copy.impactItems.single().text, PlayIntegrityFixCopyKey.IMPACT_FAILED)
        assertLiteral(legacyModel.copy.summary, "Play Integrity Fix scan failed.")
        assertLiteral(legacyModel.copy.impactItems.single().text, "Play Integrity Fix scan failed.")
    }

    @Test
    fun `thrown exception messages remain literal even when they match the fallback text`() {
        val report = failedReport("Play Integrity Fix scan failed.")
        assertEquals(PlayIntegrityFixFailureKind.MESSAGE, report.failureKind)
        val model = mapper.map(report)

        assertLiteral(model.copy.summary, "Play Integrity Fix scan failed.")
        assertLiteral(model.copy.impactItems.single().text, "Play Integrity Fix scan failed.")
        assertEquals(
            model.toDetectorReport().canonicalSnapshot(),
            mapper.map(PlayIntegrityFixReport.scanFailed()).toDetectorReport().canonicalSnapshot(),
        )

        val missing = failedReport(null)
        assertEquals(PlayIntegrityFixFailureKind.MESSAGE, missing.failureKind)
        assertMessage(mapper.map(missing).copy.summary, PlayIntegrityFixCopyKey.SUMMARY_FAILED)
        assertMessage(mapper.map(missing).copy.impactItems.single().text, PlayIntegrityFixCopyKey.IMPACT_FAILED)
    }

    private fun nativeTraceSignals(): List<PlayIntegrityFixSignal> = listOf(
        nativeSignal(
            id = "native_0",
            label = "Keystore-associated PIF trace",
            kind = PlayIntegrityFixTraceLabel.KEYSTORE_ASSOCIATED_PIF,
            detail = "7f00-7f10 r-xp /system/lib64/libkeystore.so\n7f20-7f30 r-xp /system/lib64/libpif.so",
            severity = PlayIntegrityFixSignalSeverity.DANGER,
        ),
        nativeSignal(
            id = "native_1",
            label = "Pixel props runtime trace",
            kind = PlayIntegrityFixTraceLabel.PIXEL_PROPS_RUNTIME,
            detail = "7f20-7f30 r-xp /system/lib64/libpixelprops.so",
            severity = PlayIntegrityFixSignalSeverity.WARNING,
        ),
        nativeSignal(
            id = "native_2",
            label = "PIF runtime trace",
            kind = PlayIntegrityFixTraceLabel.PIF_RUNTIME,
            detail = "7f40-7f50 r-xp /data/local/tmp/libpihooks.so (deleted)",
            severity = PlayIntegrityFixSignalSeverity.WARNING,
        ),
    )

    private fun nativeSignal(
        id: String,
        label: String,
        kind: PlayIntegrityFixTraceLabel,
        detail: String,
        severity: PlayIntegrityFixSignalSeverity,
    ): PlayIntegrityFixSignal {
        val danger = severity == PlayIntegrityFixSignalSeverity.DANGER
        return signal(
            id = id,
            label = label,
            value = if (danger) "Danger" else "Review",
            group = PlayIntegrityFixGroup.NATIVE,
            category = PlayIntegrityFixPropertyCategory.RUNTIME,
            severity = severity,
            source = PlayIntegrityFixSource.NATIVE_MAPS,
            detail = detail,
            detailMonospace = true,
            traceLabelKind = kind,
            valueKind = if (danger) PlayIntegrityFixValueKind.DANGER else PlayIntegrityFixValueKind.REVIEW,
        )
    }

    private fun traceKey(kind: PlayIntegrityFixTraceLabel): PlayIntegrityFixCopyKey = when (kind) {
        PlayIntegrityFixTraceLabel.KEYSTORE_ASSOCIATED_PIF ->
            PlayIntegrityFixCopyKey.LABEL_TRACE_KEYSTORE_ASSOCIATED_PIF

        PlayIntegrityFixTraceLabel.PIXEL_PROPS_RUNTIME ->
            PlayIntegrityFixCopyKey.LABEL_TRACE_PIXEL_PROPS_RUNTIME

        PlayIntegrityFixTraceLabel.PIF_RUNTIME -> PlayIntegrityFixCopyKey.LABEL_TRACE_PIF_RUNTIME
    }

    private fun DetectorReport.canonicalSnapshot(): List<String> = buildList {
        add("title=$title")
        add("verdict=$verdict")
        add("severity=${severity.name}")
        quickFacts.forEach { add("fact=${it.label}=${it.value}") }
        blocks.forEach { block ->
            add("block=${block.title}")
            when (block) {
                is ReportBlock.Rows -> block.rows.forEach { add("row=${it.label}|${it.value}|${it.detail}") }
                is ReportBlock.Bullets -> block.items.forEach { add("item=$it") }
                is ReportBlock.Verbatim -> block.lines.forEach { add("line=$it") }
            }
        }
    }
}
