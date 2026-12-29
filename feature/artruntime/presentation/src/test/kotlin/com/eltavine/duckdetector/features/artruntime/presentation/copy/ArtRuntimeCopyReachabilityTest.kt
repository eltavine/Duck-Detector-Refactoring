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
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeFailureKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodDetail
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodOutcome
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodResult
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodSummary
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeProbeKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeReport
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSeverity
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSignalSemantics
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeStage
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeThreadCategory
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeThreadEntry
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeUnavailableReason
import org.junit.Assert.assertEquals
import org.junit.Test

class ArtRuntimeCopyReachabilityTest {
    private val mapper = ArtRuntimeCardCopyMapper()

    @Test
    fun `every copy key is produced by at least one card mapping branch`() {
        val reached = fixtureReports().flatMap { mapper.map(it).copyKeys() }.toSet()
        val missing = ArtRuntimeCopyKey.entries.toSet() - reached
        assertEquals("Copy keys without a reachable mapping branch: $missing", emptySet<ArtRuntimeCopyKey>(), missing)
        assertEquals(94, ArtRuntimeCopyKey.entries.size)
    }

    private fun fixtureReports(): List<ArtRuntimeReport> = listOf(
        ArtRuntimeReport.loading(),
        ArtRuntimeReport.failed("error detail"),
        ArtRuntimeReport.failed("IllegalStateException: probe error", ArtRuntimeFailureKind.PROBE_FAILED),
        ArtRuntimeReport(stage = ArtRuntimeStage.FAILED, probed = false),
        cleanReport(),
        cleanReport().copy(probed = false),
        cleanReport().copy(
            probed = false,
            unavailableKind = ArtRuntimeUnavailableReason.RUNTIME_FILES_UNOBSERVED,
        ),
        cleanReport().copy(signals = listOf(signal(severity = ArtRuntimeSeverity.WARNING))),
        cleanReport().copy(
            signals = listOf(
                typedSignal(
                    ArtRuntimeProbeKind.METHOD_MODIFIERS,
                    ArtRuntimeSignalSemantics.NativeMethod("android.app.Activity.onCreate", 0x10401),
                ),
                typedSignal(ArtRuntimeProbeKind.DEBUGGER_TRACER, ArtRuntimeSignalSemantics.TracerPid(4321)),
                typedSignal(
                    ArtRuntimeProbeKind.DEBUGGER_TRACER,
                    ArtRuntimeSignalSemantics.Jdwp(connected = true, waiting = false, appDebuggable = false),
                ),
                typedSignal(ArtRuntimeProbeKind.DEBUGGER_TRACER, ArtRuntimeSignalSemantics.SeccompDisabled),
                typedSignal(
                    ArtRuntimeProbeKind.TASK_THREADS,
                    ArtRuntimeSignalSemantics.AgentThread("worker", 1, "tid=77"),
                ),
                typedSignal(ArtRuntimeProbeKind.TASK_THREADS, ArtRuntimeSignalSemantics.GlibPair),
            ),
        ),
        cleanReport().copy(seccompMode = 1),
        cleanReport().copy(seccompMode = 0),
        cleanReport().copy(seccompMode = 99),
        cleanReport().copy(
            unreadableTaskCount = 1,
            nativeFlaggedMethodCount = 1,
            debuggerConnected = true,
        ),
        cleanReport().copy(waitingForDebugger = true, isAppDebuggable = true),
        cleanReport().copy(
            threadEntries = ArtRuntimeThreadCategory.entries.map { category ->
                ArtRuntimeThreadEntry(category, "thread-${category.name}", "raw summary")
            },
        ),
        cleanReport().copy(methods = methodFixtures()),
    )

    private fun methodFixtures(): List<ArtRuntimeMethodResult> {
        val summaries = listOf(
            ArtRuntimeMethodSummary.NativeFlagged(3),
            ArtRuntimeMethodSummary.Unavailable,
            ArtRuntimeMethodSummary.CountPartial(4, 5),
            ArtRuntimeMethodSummary.CleanWithCount(5),
            ArtRuntimeMethodSummary.Clean,
            ArtRuntimeMethodSummary.Attached,
            ArtRuntimeMethodSummary.Review,
            ArtRuntimeMethodSummary.TracerPartial,
            ArtRuntimeMethodSummary.AgentHit,
            ArtRuntimeMethodSummary.GlibPair,
            ArtRuntimeMethodSummary.ReadPartial(4, 2),
        )
        return summaries.mapIndexed { index, summary ->
            ArtRuntimeMethodResult(
                probe = ArtRuntimeProbeKind.entries[index % ArtRuntimeProbeKind.entries.size],
                summary = "raw summary",
                outcome = ArtRuntimeMethodOutcome.CLEAN,
                detail = "raw detail",
                summaryCopy = summary,
                detailCopy = ArtRuntimeMethodDetail.entries[index % ArtRuntimeMethodDetail.entries.size],
            )
        }
    }

    private fun typedSignal(
        probe: ArtRuntimeProbeKind,
        semantics: ArtRuntimeSignalSemantics,
    ) = signal(probe = probe, severity = ArtRuntimeSeverity.DANGER, semantics = semantics)

    private fun ArtRuntimeCardCopy.copyKeys(): Set<ArtRuntimeCopyKey> = buildSet {
        addUi(title)
        addUi(subtitle)
        addUi(verdict)
        addUi(summary)
        headerFacts.forEach { addUi(it.label); addUi(it.value) }
        metrics.forEach { addUi(it.label); addUi(it.value) }
        sections.forEach { section ->
            addUi(section.title)
            section.rows.forEach { addUi(it.label); addUi(it.value); addUi(it.detail) }
        }
        addUi(inspectorAction)
        addUi(inspector.title)
        addUi(inspector.summary)
        addUi(inspector.closeLabel)
        addUi(inspector.overviewTitle)
        addUi(inspector.totalTasksLabel)
        addUi(inspector.totalTasksValue)
        addUi(inspector.daemonsLabel)
        addUi(inspector.daemonsValue)
        addUi(inspector.emptyTitle)
        addUi(inspector.emptySummary)
        inspector.groups.forEach { group ->
            addUi(group.label)
            group.rows.forEach { addUi(it.threadName); addUi(it.summary) }
        }
    }

    private fun MutableSet<ArtRuntimeCopyKey>.addUi(text: UiText?) {
        when (text) {
            null -> Unit
            is UiText.Literal -> Unit
            is UiText.Message -> {
                add(text.key as ArtRuntimeCopyKey)
                text.args.forEach { addArg(it) }
            }
            is UiText.Plural -> {
                add(text.key as ArtRuntimeCopyKey)
                text.args.forEach { addArg(it) }
            }
        }
    }

    private fun MutableSet<ArtRuntimeCopyKey>.addArg(arg: TextArg) {
        if (arg is TextArg.Nested) addUi(arg.text)
    }
}
