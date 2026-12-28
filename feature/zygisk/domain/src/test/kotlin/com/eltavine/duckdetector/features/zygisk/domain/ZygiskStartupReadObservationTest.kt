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

class ZygiskStartupReadObservationTest {

    @Test
    fun stockAndKsuWithoutZygiskStayClean() {
        val stock = ZygiskStartupReadObservation.evaluate(
            plain = listOf(
                StartupReadSample(syscr = 216, rchar = 4_957_190, pid = 12994),
                StartupReadSample(syscr = 213, rchar = 4_957_166, pid = 13014),
            ),
            appZygote = listOf(
                StartupReadSample(syscr = 43, rchar = 78_914, pid = 13079),
                StartupReadSample(syscr = 40, rchar = 78_890, pid = 13099),
            ),
        )
        assertEquals(ZygiskStartupReadState.CLEAN, stock.state)
        assertFalse(stock.detected)
        assertEquals(170L, stock.deltaSyscr)

        val ksuNoZygisk = ZygiskStartupReadObservation.evaluate(
            plain = listOf(
                StartupReadSample(syscr = 214, rchar = 4_957_174, pid = 23878),
                StartupReadSample(syscr = 217, rchar = 4_957_198, pid = 24023),
            ),
            appZygote = listOf(
                StartupReadSample(syscr = 42, rchar = 78_906, pid = 24077),
                StartupReadSample(syscr = 42, rchar = 78_906, pid = 24110),
            ),
        )
        assertEquals(ZygiskStartupReadState.CLEAN, ksuNoZygisk.state)
        assertFalse(ksuNoZygisk.detected)
    }

    @Test
    fun zygiskActiveAndUnloadModeTriggerDanger() {
        val active = ZygiskStartupReadObservation.evaluate(
            plain = listOf(
                StartupReadSample(syscr = 1572, rchar = 6_329_504, pid = 16067),
                StartupReadSample(syscr = 1574, rchar = 6_329_610, pid = 16087),
            ),
            appZygote = listOf(
                StartupReadSample(syscr = 42, rchar = 78_906, pid = 16149),
                StartupReadSample(syscr = 40, rchar = 78_890, pid = 16168),
            ),
        )
        assertEquals(ZygiskStartupReadState.DETECTED, active.state)
        assertTrue(active.detected)
        assertEquals(1530L, active.deltaSyscr)

        val unloadMode = ZygiskStartupReadObservation.evaluate(
            plain = listOf(
                StartupReadSample(syscr = 1505, rchar = 6_100_000, pid = 24825),
                StartupReadSample(syscr = 1502, rchar = 6_095_000, pid = 24846),
            ),
            appZygote = listOf(
                StartupReadSample(syscr = 42, rchar = 78_906, pid = 24880),
                StartupReadSample(syscr = 40, rchar = 78_890, pid = 24890),
            ),
        )
        assertEquals(ZygiskStartupReadState.DETECTED, unloadMode.state)
        assertTrue(unloadMode.detected)

        val report = ZygiskReport.loading().copy(
            stage = ZygiskStage.READY,
            startupReadDiff = unloadMode,
        )
        assertEquals(1, report.strongHitCount)
        assertEquals(DetectorStatus.danger(), report.toDetectorStatus())
    }

    @Test
    fun unstableOrReusedOrMissingSamplesFailClosed() {
        val missing = ZygiskStartupReadObservation.evaluate(
            plain = listOf(StartupReadSample(1572, 6_329_504, 1001)),
            appZygote = listOf(
                StartupReadSample(42, 78_906, 1002),
                StartupReadSample(40, 78_890, 1003),
            ),
        )
        assertEquals(ZygiskStartupReadState.UNAVAILABLE, missing.state)
        assertFalse(missing.detected)

        val reusedPid = ZygiskStartupReadObservation.evaluate(
            plain = listOf(
                StartupReadSample(1572, 6_329_504, 1001),
                StartupReadSample(1572, 6_329_504, 1001),
            ),
            appZygote = listOf(
                StartupReadSample(42, 78_906, 1002),
                StartupReadSample(40, 78_890, 1003),
            ),
        )
        assertEquals(ZygiskStartupReadState.INCONCLUSIVE, reusedPid.state)

        val unstable = ZygiskStartupReadObservation.evaluate(
            plain = listOf(
                StartupReadSample(220, 4_900_000, 1001),
                StartupReadSample(1600, 6_300_000, 1002),
            ),
            appZygote = listOf(
                StartupReadSample(42, 78_906, 1003),
                StartupReadSample(40, 78_890, 1004),
            ),
        )
        assertEquals(ZygiskStartupReadState.INCONCLUSIVE, unstable.state)
    }
}
