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

package com.eltavine.duckdetector.features.zygisk.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSemantic
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReport
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSolistAccountingState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStage
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskDetailRowCopy
import com.eltavine.duckdetector.features.zygisk.presentation.rowIcon

internal class ZygiskMethodCopyMapper {
    private val provider = ZygiskProviderCopyMapper()
    private val startup = ZygiskStartupCopyMapper()
    private val ptrace = ZygiskSystemPtraceCopyMapper()

    fun map(report: ZygiskReport): List<ZygiskDetailRowCopy> = when (report.stage) {
        ZygiskStage.LOADING -> placeholders(
            value = text(ZygiskCopyKey.VALUE_PENDING),
            status = DetectorStatus.info(InfoKind.SUPPORT),
        )
        ZygiskStage.FAILED -> placeholders(
            value = text(ZygiskCopyKey.VALUE_ERROR),
            status = DetectorStatus.info(InfoKind.ERROR),
        )
        ZygiskStage.READY -> report.methods.map(::row) + ptrace.map(report.systemPtrace)
    }

    private fun placeholders(value: UiText, status: DetectorStatus): List<ZygiskDetailRowCopy> =
        ZygiskMethod.entries.map { method ->
            ZygiskDetailRowCopy(
                label = methodLabelText(method),
                value = value,
                status = status,
                detail = emptyList(),
                icon = method.rowIcon(),
            )
        }

    private fun row(method: com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodResult): ZygiskDetailRowCopy {
        val content = content(method.copySemantic, method)
        return ZygiskDetailRowCopy(
            label = methodLabelText(method.method),
            value = content.value,
            status = methodStatus(method.outcome),
            detail = content.detail,
            icon = method.method.rowIcon(),
        )
    }

    private data class Content(val value: UiText, val detail: List<UiText>)

    private fun content(
        semantic: ZygiskMethodSemantic,
        method: com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodResult,
    ): Content = when (semantic) {
        ZygiskMethodSemantic.Raw -> Content(
            value = literal(method.summary),
            detail = if (method.detail.isEmpty()) emptyList() else listOf(literal(method.detail)),
        )
        is ZygiskMethodSemantic.FdTrap -> Content(
            value = methodSummaryText(semantic.summaryKey),
            detail = listOf(
                semantic.detail?.let {
                    fdTrapDetailText(semantic.detailKind, semantic.detailParameter, it)
                } ?: text(ZygiskCopyKey.METHOD_DETAIL_FD_TRAP_FALLBACK),
            ),
        )
        is ZygiskMethodSemantic.NativeSnapshot -> fixed(
            semantic.summaryKey, ZygiskCopyKey.METHOD_DETAIL_NATIVE_SNAPSHOT,
        )
        is ZygiskMethodSemantic.LinkerNamespace -> fixed(
            semantic.summaryKey, ZygiskCopyKey.METHOD_DETAIL_LINKER_NAMESPACE,
        )
        is ZygiskMethodSemantic.MapsSmaps -> fixed(semantic.summaryKey, ZygiskCopyKey.METHOD_DETAIL_MAPS_SMAPS)
        is ZygiskMethodSemantic.ThreadsFds -> fixed(semantic.summaryKey, ZygiskCopyKey.METHOD_DETAIL_THREADS_FDS)
        is ZygiskMethodSemantic.AtexitHandlers -> {
            val table = semantic.table
            Content(
                value = methodSummaryText(semantic.summaryKey),
                detail = listOf(
                    text(
                        ZygiskCopyKey.METHOD_DETAIL_ATEXIT,
                        raw(table.detail), count(table.entries), count(table.nullEntries),
                        count(table.extractedEntries), count(table.anchoredGaps),
                        count(table.anonymousCallbacks), count(table.unmappedCallbacks),
                    ),
                ),
            )
        }
        is ZygiskMethodSemantic.PthreadKeyDestructors -> {
            val table = semantic.table
            Content(
                value = methodSummaryText(semantic.summaryKey),
                detail = listOf(
                    text(
                        ZygiskCopyKey.METHOD_DETAIL_PTHREAD,
                        raw(table.detail), count(table.activeKeys), count(table.deletedKeys),
                        count(table.staleUnmappedDestructors), count(table.danglingActiveDestructors),
                        count(table.anonymousDestructors),
                    ),
                ),
            )
        }
        is ZygiskMethodSemantic.SolistAtexitHeap -> Content(
            value = methodSummaryText(semantic.summaryKey),
            detail = solistDetail(semantic),
        )
        is ZygiskMethodSemantic.SimdStackResidue -> Content(
            value = methodSummaryText(semantic.summaryKey),
            detail = listOf(
                text(
                    ZygiskCopyKey.METHOD_DETAIL_SIMD,
                    count(semantic.observation.locators),
                    count(semantic.observation.descriptors),
                ),
            ),
        )
        is ZygiskMethodSemantic.StartupProcfs -> Content(
            value = semantic.timing.state.procfsText(),
            detail = semantic.timing.procfsLines(),
        )
        is ZygiskMethodSemantic.ProviderStartupIo -> Content(
            value = startup.summary(semantic.state, semantic.candidate),
            detail = startup.detailLines(semantic.io, semantic.state, semantic.configuration),
        )
        is ZygiskMethodSemantic.ProviderConfiguration -> Content(
            value = provider.summary(semantic.configuration),
            detail = provider.detailLines(semantic.configuration),
        )
    }

    private fun fixed(summary: com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSummaryKey, detail: ZygiskCopyKey) =
        Content(value = methodSummaryText(summary), detail = listOf(text(detail)))

    private fun solistDetail(semantic: ZygiskMethodSemantic.SolistAtexitHeap): List<UiText> {
        val accounting = semantic.accounting
        val base = text(ZygiskCopyKey.METHOD_DETAIL_SOLIST_BASE)
        if (accounting.state == ZygiskSolistAccountingState.NOT_EVALUATED) return listOf(base)
        val state = nested(
            text(
                when (accounting.state) {
                    ZygiskSolistAccountingState.EVALUATED -> ZygiskCopyKey.SOLIST_STATE_EVALUATED
                    ZygiskSolistAccountingState.PARTIAL -> ZygiskCopyKey.SOLIST_STATE_PARTIAL
                    ZygiskSolistAccountingState.UNAVAILABLE -> ZygiskCopyKey.SOLIST_STATE_UNAVAILABLE
                    ZygiskSolistAccountingState.NOT_EVALUATED -> ZygiskCopyKey.METHOD_DETAIL_SOLIST_BASE
                },
            ),
        )
        val reason = if (accounting.reason.isBlank()) literal("") else {
            text(ZygiskCopyKey.METHOD_DETAIL_SOLIST_REASON, raw(accounting.reason))
        }
        return listOf(
            text(
                ZygiskCopyKey.METHOD_DETAIL_SOLIST_ACCOUNTING,
                nested(base),
                state,
                nested(flagText(accounting.countersEvaluated)),
                nested(flagText(accounting.allocatorEvaluated)),
                count(accounting.dlpiAdds),
                count(accounting.dlpiSubs),
                count(accounting.observedEntries),
                count(accounting.matchedBlocks),
                count(accounting.unfilledHoles),
                count(accounting.reclaimedBlocks),
                nested(reason),
            ),
        )
    }
}
