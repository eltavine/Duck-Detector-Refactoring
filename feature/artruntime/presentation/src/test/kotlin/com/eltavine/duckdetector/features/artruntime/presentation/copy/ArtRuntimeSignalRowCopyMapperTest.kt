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

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeProbeKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeReport
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSeverity
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSignalSemantics
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeStage
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeUnavailableReason
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeRowIcon
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ArtRuntimeSignalRowCopyMapperTest {
    private val mapper = ArtRuntimeRowCopyMapper()

    @Test
    fun `loading, failed, clean, and reduced coverage rows keep status and raw fallback detail`() {
        val loading = mapper.signalRows(ArtRuntimeReport.loading()).single()
        assertMessage(loading.label, ArtRuntimeCopyKey.SIGNAL_LOADING_LABEL)
        assertMessage(loading.value, ArtRuntimeCopyKey.VALUE_PENDING)
        assertStatus(loading.status, DetectorStatus.info(InfoKind.SUPPORT))
        assertNull(loading.detail)

        val failed = mapper.signalRows(ArtRuntimeReport.failed("ignored here")).single()
        assertMessage(failed.label, ArtRuntimeCopyKey.SIGNAL_LOADING_LABEL)
        assertMessage(failed.value, ArtRuntimeCopyKey.VALUE_ERROR)
        assertStatus(failed.status, DetectorStatus.info(InfoKind.ERROR))

        val clean = mapper.signalRows(cleanReport()).single()
        assertMessage(clean.label, ArtRuntimeCopyKey.SIGNAL_READY_LABEL)
        assertMessage(clean.value, ArtRuntimeCopyKey.VALUE_CLEAN)
        assertStatus(clean.status, DetectorStatus.allClear())
        assertMessage(clean.detail, ArtRuntimeCopyKey.NO_UNEXPECTED_SIGNALS_DETAIL)

        val reduced = cleanReport().copy(probed = false)
        val fallback = mapper.signalRows(reduced).single()
        assertMessage(fallback.label, ArtRuntimeCopyKey.SIGNAL_READY_LABEL)
        assertMessage(fallback.value, ArtRuntimeCopyKey.VALUE_UNAVAILABLE)
        assertStatus(fallback.status, DetectorStatus.info(InfoKind.SUPPORT))
        assertMessage(fallback.detail, ArtRuntimeCopyKey.NO_UNEXPECTED_SIGNALS_DETAIL)

        val typed = mapper.signalRows(
            reduced.copy(unavailableKind = ArtRuntimeUnavailableReason.RUNTIME_FILES_UNOBSERVED),
        ).single()
        assertMessage(typed.detail, ArtRuntimeCopyKey.SUMMARY_UNAVAILABLE_RUNTIME_FILES)

        val raw = mapper.signalRows(reduced.copy(unavailableReason = "seccomp filter denied /proc")).single()
        assertLiteral(raw.detail, "seccomp filter denied /proc")
    }

    @Test
    fun `unknown signal semantics preserve raw evidence, monospace, severity, and probe icon`() {
        val probes = listOf(
            ArtRuntimeProbeKind.METHOD_MODIFIERS to ArtRuntimeRowIcon.METHOD_FLAG,
            ArtRuntimeProbeKind.DEBUGGER_TRACER to ArtRuntimeRowIcon.DEBUGGER,
            ArtRuntimeProbeKind.TASK_THREADS to ArtRuntimeRowIcon.THREADS,
        )
        for ((probe, icon) in probes) {
            val warning = signal(probe = probe, label = "raw-%s-label", value = "raw-value", detail = "raw %d detail")
            val warningRows = mapper.signalRows(cleanReport().copy(signals = listOf(warning)))
            val warningRow = warningRows.single()
            assertLiteral(warningRow.label, "raw-%s-label")
            assertLiteral(warningRow.value, "raw-value")
            assertLiteral(warningRow.detail, "raw %d detail")
            assertStatus(warningRow.status, DetectorStatus.warning())
            assertEquals(icon, warningRow.icon)
            assertEquals(false, warningRow.detailMonospace)

            val danger = warning.copy(severity = ArtRuntimeSeverity.DANGER, detailMonospace = true)
            val dangerRow = mapper.signalRows(cleanReport().copy(signals = listOf(danger))).single()
            assertStatus(dangerRow.status, DetectorStatus.danger())
            assertEquals(true, dangerRow.detailMonospace)
            assertLiteral(dangerRow.detail, "raw %d detail")
        }
    }

    @Test
    fun `native method signal renders raw identifier and modifier hex as typed arguments`() {
        val row = mapper.signalRows(
            cleanReport().copy(
                signals = listOf(
                    signal(
                        probe = ArtRuntimeProbeKind.METHOD_MODIFIERS,
                        severity = ArtRuntimeSeverity.DANGER,
                        detailMonospace = true,
                        semantics = ArtRuntimeSignalSemantics.NativeMethod("java.lang.Object.toString", 0x10401),
                    ),
                ),
            ),
        ).single()

        assertLiteral(row.label, "java.lang.Object.toString")
        assertMessage(row.value, ArtRuntimeCopyKey.SIGNAL_METHOD_NATIVE_VALUE)
        assertMessage(
            row.detail,
            ArtRuntimeCopyKey.SIGNAL_METHOD_NATIVE_DETAIL,
            raw("java.lang.Object.toString"),
            raw("0x10401"),
        )
        assertStatus(row.status, DetectorStatus.danger())
        assertEquals(true, row.detailMonospace)
        assertEquals(ArtRuntimeRowIcon.METHOD_FLAG, row.icon)
    }

    @Test
    fun `tracer, seccomp, and glib semantics use fixed text while preserving technical arguments`() {
        val tracer = mapper.signalRows(
            cleanReport().copy(
                signals = listOf(
                    signal(
                        probe = ArtRuntimeProbeKind.DEBUGGER_TRACER,
                        severity = ArtRuntimeSeverity.DANGER,
                        detailMonospace = true,
                        semantics = ArtRuntimeSignalSemantics.TracerPid(4321),
                    ),
                ),
            ),
        ).single()
        assertMessage(tracer.label, ArtRuntimeCopyKey.SIGNAL_TRACER_LABEL)
        assertMessage(tracer.value, ArtRuntimeCopyKey.SIGNAL_TRACER_VALUE, raw("4321"))
        assertMessage(tracer.detail, ArtRuntimeCopyKey.SIGNAL_TRACER_DETAIL, raw("4321"))
        assertEquals(ArtRuntimeRowIcon.DEBUGGER, tracer.icon)
        assertEquals(true, tracer.detailMonospace)

        val seccomp = mapper.signalRows(
            cleanReport().copy(
                signals = listOf(
                    signal(
                        probe = ArtRuntimeProbeKind.DEBUGGER_TRACER,
                        severity = ArtRuntimeSeverity.WARNING,
                        semantics = ArtRuntimeSignalSemantics.SeccompDisabled,
                    ),
                ),
            ),
        ).single()
        assertMessage(seccomp.label, ArtRuntimeCopyKey.SIGNAL_SECCOMP_LABEL)
        assertMessage(seccomp.value, ArtRuntimeCopyKey.SIGNAL_SECCOMP_VALUE)
        assertMessage(seccomp.detail, ArtRuntimeCopyKey.SIGNAL_SECCOMP_DETAIL)
        assertStatus(seccomp.status, DetectorStatus.warning())

        val glib = mapper.signalRows(
            cleanReport().copy(
                signals = listOf(
                    signal(
                        probe = ArtRuntimeProbeKind.TASK_THREADS,
                        semantics = ArtRuntimeSignalSemantics.GlibPair,
                    ),
                ),
            ),
        ).single()
        assertMessage(glib.label, ArtRuntimeCopyKey.SIGNAL_GLIB_LABEL)
        assertMessage(glib.value, ArtRuntimeCopyKey.SIGNAL_GLIB_VALUE, raw("gmain"), raw("gdbus"))
        assertMessage(glib.detail, ArtRuntimeCopyKey.SIGNAL_GLIB_DETAIL)
        assertEquals(ArtRuntimeRowIcon.THREADS, glib.icon)
    }

    @Test
    fun `jdwp flags render connected and waiting values with raw diagnostic arguments`() {
        val connected = mapper.signalRows(
            cleanReport().copy(
                signals = listOf(
                    signal(
                        probe = ArtRuntimeProbeKind.DEBUGGER_TRACER,
                        severity = ArtRuntimeSeverity.DANGER,
                        semantics = ArtRuntimeSignalSemantics.Jdwp(
                            connected = true,
                            waiting = true,
                            appDebuggable = false,
                        ),
                    ),
                ),
            ),
        ).single()
        assertMessage(connected.label, ArtRuntimeCopyKey.SIGNAL_JDWP_LABEL)
        assertMessage(connected.value, ArtRuntimeCopyKey.SIGNAL_JDWP_CONNECTED)
        assertMessage(
            connected.detail,
            ArtRuntimeCopyKey.SIGNAL_JDWP_DETAIL,
            raw("true"),
            raw("true"),
            raw("FLAG_DEBUGGABLE=false"),
        )

        val waiting = mapper.signalRows(
            cleanReport().copy(
                signals = listOf(
                    signal(
                        probe = ArtRuntimeProbeKind.DEBUGGER_TRACER,
                        semantics = ArtRuntimeSignalSemantics.Jdwp(
                            connected = false,
                            waiting = false,
                            appDebuggable = true,
                        ),
                    ),
                ),
            ),
        ).single()
        assertMessage(waiting.value, ArtRuntimeCopyKey.VALUE_WAITING)
        assertMessage(
            waiting.detail,
            ArtRuntimeCopyKey.SIGNAL_JDWP_DETAIL,
            raw("false"),
            raw("false"),
            raw("FLAG_DEBUGGABLE=true"),
        )
    }

    @Test
    fun `agent thread semantics use plural count and raw comm and tids without changing probe icon`() {
        for ((count, label) in listOf(1 to "worker", 3 to "pool-a")) {
            val row = mapper.signalRows(
                cleanReport().copy(
                    signals = listOf(
                        signal(
                            probe = ArtRuntimeProbeKind.TASK_THREADS,
                            severity = ArtRuntimeSeverity.DANGER,
                            detailMonospace = true,
                            semantics = ArtRuntimeSignalSemantics.AgentThread(
                                comm = label,
                                count = count,
                                tidSummary = "tids 101, 202",
                            ),
                        ),
                    ),
                ),
            ).single()

            assertMessage(row.label, ArtRuntimeCopyKey.SIGNAL_AGENT_LABEL, raw(label))
            assertPlural(row.value, ArtRuntimeCopyKey.SIGNAL_AGENT_VALUE, count, counted(count))
            assertMessage(
                row.detail,
                ArtRuntimeCopyKey.SIGNAL_AGENT_DETAIL,
                raw(label),
                raw("tids 101, 202"),
            )
            assertStatus(row.status, DetectorStatus.danger())
            assertEquals(true, row.detailMonospace)
            assertEquals(ArtRuntimeRowIcon.THREADS, row.icon)
        }
    }
}
