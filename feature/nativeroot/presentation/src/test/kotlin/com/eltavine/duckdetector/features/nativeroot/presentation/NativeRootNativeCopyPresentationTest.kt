/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *     http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.eltavine.duckdetector.features.nativeroot.presentation

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.core.copy.TextArg as CopyArg
import com.eltavine.duckdetector.core.copy.UiText as CopyUiText
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFinding
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingCopy
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingSeverity
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootGroup
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethod
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodCopy
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodOutcome
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodResult
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootNativeCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootReport
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootStage
import com.eltavine.duckdetector.features.nativeroot.presentation.copy.NativeRootNativeCopyKey
import com.eltavine.duckdetector.features.nativeroot.presentation.model.NativeRootDetailRowModel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NativeRootNativeCopyPresentationTest {

    private val label = DomainCopyText.Message(NativeRootNativeCopyId.PRCTL_LABEL)
    private val value = DomainCopyText.Message(NativeRootNativeCopyId.PRCTL_VALUE_ERRNO, DomainCopyArg.Literal("13"))
    private val detail = DomainCopyText.Message(
        NativeRootNativeCopyId.PRCTL_DETAIL_ALTERNATIVE,
        DomainCopyArg.Literal("2"),
        DomainCopyArg.Nested(DomainCopyText.Message(NativeRootNativeCopyId.PRCTL_DETAIL_VERSION, DomainCopyArg.Literal("v1"))),
    )

    @Test
    fun `native finding copy replaces label value and detail for display only`() {
        val finding = finding(NativeRootFindingCopy(label = label, value = value, detail = detail))
        val row = NativeRootDetailRowModel(
            label = "raw label",
            value = "raw value",
            status = DetectorStatus(DetectionSeverity.WARNING),
            detail = "raw detail",
            detailMonospace = true,
        )

        val mapped = typedFindingRows(listOf(row), report(listOf(finding)), listOf(finding), nativePlaceholderKeys).single()
        val copy = mapped.copy!!

        assertEquals(CopyUiText.Message(NativeRootNativeCopyKey.PRCTL_LABEL), copy.label)
        assertEquals(
            CopyUiText.Message(NativeRootNativeCopyKey.PRCTL_VALUE_ERRNO, listOf(CopyArg.Literal("13"))),
            copy.value,
        )
        val expectedDetail = CopyUiText.Message(
            NativeRootNativeCopyKey.PRCTL_DETAIL_ALTERNATIVE,
            listOf(
                CopyArg.Literal("2"),
                CopyArg.Nested(
                    CopyUiText.Message(NativeRootNativeCopyKey.PRCTL_DETAIL_VERSION, listOf(CopyArg.Literal("v1"))),
                ),
            ),
        )
        assertEquals(expectedDetail, copy.detail)
        assertEquals("raw label", mapped.label)
        assertEquals("raw value", mapped.value)
        assertEquals("raw detail", mapped.detail)
        assertTrue(mapped.detailMonospace)
    }

    @Test
    fun `finding without a typed copy keeps every raw field as a literal`() {
        val finding = finding(null)
        val row = row()

        val copy = typedFindingRows(listOf(row), report(listOf(finding)), listOf(finding), nativePlaceholderKeys).single().copy!!

        assertEquals(CopyUiText.Literal("raw label"), copy.label)
        assertEquals(CopyUiText.Literal("raw value"), copy.value)
        assertEquals(CopyUiText.Literal("raw detail"), copy.detail)
    }

    @Test
    fun `partially typed finding falls back per field without losing the label copy`() {
        val finding = finding(NativeRootFindingCopy(label = label))
        val row = row()

        val copy = typedFindingRows(listOf(row), report(listOf(finding)), listOf(finding), nativePlaceholderKeys).single().copy!!

        assertEquals(CopyUiText.Message(NativeRootNativeCopyKey.PRCTL_LABEL), copy.label)
        assertEquals(CopyUiText.Literal("raw value"), copy.value)
        assertEquals(CopyUiText.Literal("raw detail"), copy.detail)
    }

    @Test
    fun `native detail copy is addressed through the typed copy key adapter`() {
        val converted = detail.toCopyText() as CopyUiText.Message

        assertEquals(NativeRootNativeCopyKey.PRCTL_DETAIL_ALTERNATIVE, converted.key)
        assertEquals(CopyArg.Literal("2"), converted.args[0])
        val nested = (converted.args[1] as CopyArg.Nested).text as CopyUiText.Message
        assertEquals(NativeRootNativeCopyKey.PRCTL_DETAIL_VERSION, nested.key)
        assertEquals(CopyArg.Literal("v1"), nested.args.single())
    }

    @Test
    fun `typed method copy carries nested native detail while raw method row stays canonical`() {
        val result = NativeRootMethodResult(
            method = NativeRootMethod.KERNELPATCH_SUPERKEY,
            summary = "Clean",
            outcome = NativeRootMethodOutcome.CLEAN,
            detail = "raw superkey detail",
            copy = NativeRootMethodCopy(
                summary = DomainCopyText.Message(NativeRootCopyId.VALUE_CLEAN),
                detail = DomainCopyText.Message(NativeRootCopyId.M_SUPERKEY_DETAIL, DomainCopyArg.Nested(label)),
            ),
        )
        val mapped = buildMethodRows(report(methods = listOf(result))).single { it.label == result.label }
        val copy = mapped.copy!!

        assertEquals(NativeRootCopyId.METHOD_ROW_SUPERKEY, (copy.label as CopyUiText.Message).key)
        assertEquals(NativeRootCopyId.VALUE_CLEAN, (copy.value as CopyUiText.Message).key)
        val detailMessage = copy.detail as CopyUiText.Message
        assertEquals(NativeRootCopyId.M_SUPERKEY_DETAIL, detailMessage.key)
        val nested = detailMessage.args.single() as CopyArg.Nested
        assertEquals(NativeRootNativeCopyKey.PRCTL_LABEL, (nested.text as CopyUiText.Message).key)
        assertEquals("Clean", mapped.value)
        assertEquals("raw superkey detail", mapped.detail)
    }

    @Test
    fun `untyped method result falls back to literal summary and detail`() {
        val result = NativeRootMethodResult(
            method = NativeRootMethod.KERNELPATCH_SUPERKEY,
            summary = "Clean",
            outcome = NativeRootMethodOutcome.CLEAN,
            detail = "raw superkey detail",
        )
        val copy = buildMethodRows(report(methods = listOf(result))).single { it.label == result.label }.copy!!

        assertEquals(NativeRootCopyId.METHOD_ROW_SUPERKEY, (copy.label as CopyUiText.Message).key)
        assertEquals(CopyUiText.Literal("Clean"), copy.value)
        assertEquals(CopyUiText.Literal("raw superkey detail"), copy.detail)
    }

    @Test
    fun `method copy follows result order and leaves the four timing rows intact`() {
        val methods = listOf(
            NativeRootMethodResult(NativeRootMethod.SIGNAL_SUMMARY, "first", NativeRootMethodOutcome.CLEAN, "a"),
            NativeRootMethodResult(NativeRootMethod.PRCTL_PROBE, "second", NativeRootMethodOutcome.SUPPORT, "b"),
        )
        val rows = buildMethodRows(report(methods = methods))
        for ((index, result) in methods.withIndex()) {
            val row = rows[index]
            val copy = requireNotNull(row.copy)
            assertEquals(result.label, row.label)
            assertEquals(methodLabel(result.method), copy.label)
            assertEquals(CopyUiText.Literal(result.summary), copy.value)
            assertEquals(CopyUiText.Literal(result.detail), copy.detail)
        }
        assertEquals(
            listOf(
                NativeRootCopyId.METHOD_ROW_WRAPPER_LEAK,
                NativeRootCopyId.ROW_SRCU_TIMING,
                NativeRootCopyId.METHOD_INIT_RC_TIMING_LABEL,
                NativeRootCopyId.METHOD_ROW_KSU_TIMING,
                NativeRootCopyId.METHOD_ROW_SYSCALL_TIMING,
            ),
            rows.drop(methods.size).map { (it.copy!!.label as CopyUiText.Message).key },
        )
    }

    private fun finding(copy: NativeRootFindingCopy?): NativeRootFinding = NativeRootFinding(
        id = "syscall_0",
        label = "raw label",
        value = "raw value",
        detail = "raw detail",
        group = NativeRootGroup.SYSCALL,
        severity = NativeRootFindingSeverity.WARNING,
        detailMonospace = true,
        copy = copy,
    )

    private fun row(): NativeRootDetailRowModel = NativeRootDetailRowModel(
        label = "raw label",
        value = "raw value",
        status = DetectorStatus(DetectionSeverity.WARNING),
        detail = "raw detail",
        detailMonospace = true,
    )

    private fun report(
        findings: List<NativeRootFinding> = emptyList(),
        methods: List<NativeRootMethodResult> = emptyList(),
    ): NativeRootReport = NativeRootReport(
        stage = NativeRootStage.READY,
        findings = findings,
        rootDetected = false,
        kernelSuDetected = false,
        aPatchDetected = false,
        magiskDetected = false,
        susfsDetected = false,
        kernelSuVersion = 0L,
        nativeAvailable = true,
        prctlProbeHit = false,
        susfsProbeHit = false,
        pathHitCount = 0,
        pathCheckCount = 0,
        processHitCount = 0,
        processCheckedCount = 0,
        processDeniedCount = 0,
        cgroupAvailable = false,
        cgroupPathCheckCount = 0,
        cgroupAccessiblePathCount = 0,
        cgroupProcessCheckedCount = 0,
        cgroupProcDeniedCount = 0,
        cgroupHitCount = 0,
        kernelHitCount = 0,
        kernelSourceCount = 0,
        propertyHitCount = 0,
        propertyCheckCount = 0,
        methods = methods,
    )
}
