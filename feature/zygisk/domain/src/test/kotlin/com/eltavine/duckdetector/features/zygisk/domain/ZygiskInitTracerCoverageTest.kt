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

package com.eltavine.duckdetector.features.zygisk.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ZygiskInitTracerCoverageTest {

    private fun cleanReport(
        initTracer: ZygiskInitTracerObservation,
        nativeStrongHitCount: Int = 0,
    ) = ZygiskReport(
        stage = ZygiskStage.READY,
        fdTrapAvailable = true,
        fdTrapDetected = false,
        nativeAvailable = true,
        heapAvailable = true,
        nativeStrongHitCount = nativeStrongHitCount,
        heuristicHitCount = 0,
        tracerPid = 0,
        signals = emptyList(),
        methods = emptyList(),
        references = emptyList(),
        atexitTable = ZygiskAtexitObservation(state = ZygiskAtexitState.COLLECTED),
        initTracer = initTracer,
    )

    @Test
    fun `observed PID 1 tracer escalates to danger even if aggregate counter is zero`() {
        val report = cleanReport(
            initTracer = ZygiskInitTracerObservation(
                state = ZygiskInitTracerState.EVALUATED,
                initTracedThreads = 1,
                initDerivedThreads = 3,
                untracedBaselineSyscr = 3,
                tracedControlDelta = 2,
                perThreadSyscr = 7,
                initExcessSyscr = 16,
                roundsConfirmed = 2,
            ),
            nativeStrongHitCount = 0,
        )

        assertTrue(report.initTracer.hasEvidence)
        assertEquals(1, report.strongHitCount)
        assertFalse(report.fullyClean)
        assertFalse(report.supportOnly)
        assertEquals(DetectorStatus.danger(), report.toDetectorStatus())
    }

    @Test
    fun `evaluated zero traced threads keeps clean status`() {
        val report = cleanReport(
            initTracer = ZygiskInitTracerObservation(
                state = ZygiskInitTracerState.EVALUATED,
                initTracedThreads = 0,
                initDerivedThreads = 1,
                untracedBaselineSyscr = 3,
                tracedControlDelta = 2,
                perThreadSyscr = 7,
                initExcessSyscr = 0,
                roundsConfirmed = 2,
            ),
        )

        assertFalse(report.initTracer.hasEvidence)
        assertTrue(report.fullyClean)
        assertEquals(DetectorStatus.allClear(), report.toDetectorStatus())
    }

    @Test
    fun `non-evaluated states never assert traced evidence`() {
        ZygiskInitTracerState.entries
            .filter { it != ZygiskInitTracerState.EVALUATED }
            .forEach { state ->
                val obs = ZygiskInitTracerObservation(state = state, initTracedThreads = 1)
                assertFalse(state.name, obs.hasEvidence)
            }
    }
}
