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
                StartupReadSample(
                    syscr = 219,
                    rchar = 4_967_123,
                    pid = 15240,
                    earlySyscr = 195,
                    earlyRchar = 4_888_408,
                ),
                StartupReadSample(
                    syscr = 223,
                    rchar = 4_967_150,
                    pid = 15270,
                    earlySyscr = 199,
                    earlyRchar = 4_888_440,
                ),
            ),
            appZygote = listOf(
                StartupReadSample(syscr = 46, rchar = 79_105, pid = 15330),
                StartupReadSample(syscr = 45, rchar = 79_097, pid = 15360),
            ),
            ordinary = listOf(
                StartupReadSample(
                    syscr = 231,
                    rchar = 5_032_849,
                    pid = 15400,
                    earlySyscr = 195,
                    earlyRchar = 4_888_408,
                ),
                StartupReadSample(
                    syscr = 233,
                    rchar = 5_032_865,
                    pid = 15418,
                    earlySyscr = 197,
                    earlyRchar = 4_888_424,
                ),
            ),
            requireOrdinary = true,
        )
        assertEquals(ZygiskStartupReadState.CLEAN, stock.state)
        assertEquals(ZygiskStartupReadTrigger.NONE, stock.trigger)
        assertFalse(stock.detected)
        assertEquals(0L, stock.earlyDeltaReadRes)
    }

    @Test
    fun zygiskActiveAndUnloadModeTriggerWarning() {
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
        assertEquals(ZygiskStartupReadTrigger.ISOLATED_VS_APP_ZYGOTE, active.trigger)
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
        assertEquals(0, report.strongHitCount)
        assertEquals(1, report.effectiveHeuristicHitCount)
        assertEquals(DetectorStatus.warning(), report.toDetectorStatus())
        assertEquals(DetectorStatus.warning(), report.copy(heuristicHitCount = 1).toDetectorStatus())
        assertEquals(DetectorStatus.danger(), report.copy(nativeStrongHitCount = 1).toDetectorStatus())
    }

    @Test
    fun zygiskNextEarlyPreFactoryReadIpcTriggersWarning() {
        val zygiskNext = ZygiskStartupReadObservation.evaluate(
            plain = listOf(
                StartupReadSample(
                    syscr = 222,
                    rchar = 4_967_142,
                    pid = 5150,
                    earlySyscr = 198,
                    earlyRchar = 4_888_432,
                ),
                StartupReadSample(
                    syscr = 219,
                    rchar = 4_967_118,
                    pid = 5230,
                    earlySyscr = 195,
                    earlyRchar = 4_888_408,
                ),
            ),
            appZygote = listOf(
                StartupReadSample(syscr = 44, rchar = 79_089, pid = 5550),
                StartupReadSample(syscr = 44, rchar = 79_089, pid = 5610),
            ),
            ordinary = listOf(
                StartupReadSample(
                    syscr = 243,
                    rchar = 5_033_791,
                    pid = 5770,
                    earlySyscr = 207,
                    earlyRchar = 4_889_350,
                ),
                StartupReadSample(
                    syscr = 239,
                    rchar = 5_033_759,
                    pid = 5810,
                    earlySyscr = 203,
                    earlyRchar = 4_889_318,
                ),
            ),
            requireOrdinary = true,
        )
        assertEquals(ZygiskStartupReadState.DETECTED, zygiskNext.state)
        assertEquals(ZygiskStartupReadTrigger.ORDINARY_VS_ISOLATED_EARLY, zygiskNext.trigger)
        assertTrue(zygiskNext.detected)
        assertEquals(846L, zygiskNext.earlyDeltaReadRes)
        assertEquals(8L, zygiskNext.earlyDeltaSyscr)

        val report = ZygiskReport.loading().copy(
            stage = ZygiskStage.READY,
            startupReadDiff = zygiskNext,
        )
        assertEquals(0, report.strongHitCount)
        assertEquals(1, report.effectiveHeuristicHitCount)
        assertEquals(DetectorStatus.warning(), report.toDetectorStatus())
        assertEquals(DetectorStatus.warning(), report.copy(heuristicHitCount = 1).toDetectorStatus())
        assertEquals(DetectorStatus.danger(), report.copy(nativeStrongHitCount = 1).toDetectorStatus())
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

        val missingOrdinary = ZygiskStartupReadObservation.evaluate(
            plain = listOf(
                StartupReadSample(216, 4_957_190, 1001, 195, 4_888_408),
                StartupReadSample(213, 4_957_166, 1002, 199, 4_888_440),
            ),
            appZygote = listOf(
                StartupReadSample(43, 78_914, 1003),
                StartupReadSample(40, 78_890, 1004),
            ),
            ordinary = listOf(StartupReadSample(231, 5_032_849, 1005, 195, 4_888_408)),
            requireOrdinary = true,
        )
        assertEquals(ZygiskStartupReadState.UNAVAILABLE, missingOrdinary.state)
        assertFalse(missingOrdinary.detected)

        val missingEarlySnapshot = ZygiskStartupReadObservation.evaluate(
            plain = listOf(
                StartupReadSample(216, 4_957_190, 1001),
                StartupReadSample(213, 4_957_166, 1002),
            ),
            appZygote = listOf(
                StartupReadSample(43, 78_914, 1003),
                StartupReadSample(40, 78_890, 1004),
            ),
            ordinary = listOf(
                StartupReadSample(231, 5_032_849, 1005),
                StartupReadSample(233, 5_032_865, 1006),
            ),
            requireOrdinary = true,
        )
        assertEquals(ZygiskStartupReadState.INCONCLUSIVE, missingEarlySnapshot.state)
        assertFalse(missingEarlySnapshot.detected)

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

    @Test
    fun unavailableAndInconclusiveReduceCoverageWithoutOverridingStrongerFindings() {
        fun cleanBaseReport(observation: ZygiskStartupReadObservation) = ZygiskReport.loading().copy(
            stage = ZygiskStage.READY,
            fdTrapAvailable = true,
            nativeAvailable = true,
            tracerPid = 0,
            simdStack = ZygiskSimdStackObservation(ZygiskSimdStackState.COLLECTED, 1, 0),
            atexitTable = ZygiskAtexitObservation(state = ZygiskAtexitState.COLLECTED),
            pthreadKeyTable = ZygiskPthreadKeyObservation(state = ZygiskPthreadKeyState.COLLECTED),
            startupReadDiff = observation,
        )

        val clean = cleanBaseReport(ZygiskStartupReadObservation(state = ZygiskStartupReadState.CLEAN))
        assertFalse(clean.startupReadDiff.reducedCoverage)
        assertFalse(clean.supportOnly)
        assertTrue(clean.fullyClean)
        assertEquals(DetectorStatus.allClear(), clean.toDetectorStatus())

        for (state in listOf(ZygiskStartupReadState.UNAVAILABLE, ZygiskStartupReadState.INCONCLUSIVE)) {
            val reduced = cleanBaseReport(ZygiskStartupReadObservation(state = state))
            assertTrue(reduced.startupReadDiff.reducedCoverage)
            assertTrue(reduced.supportOnly)
            assertFalse(reduced.fullyClean)
            assertEquals(DetectorStatus.info(com.eltavine.duckdetector.core.evidence.InfoKind.SUPPORT), reduced.toDetectorStatus())

            val withHeuristic = reduced.copy(heuristicHitCount = 1)
            assertFalse(withHeuristic.supportOnly)
            assertFalse(withHeuristic.fullyClean)
            assertEquals(DetectorStatus.warning(), withHeuristic.toDetectorStatus())

            val withStrongHit = reduced.copy(nativeStrongHitCount = 1)
            assertFalse(withStrongHit.supportOnly)
            assertFalse(withStrongHit.fullyClean)
            assertEquals(DetectorStatus.danger(), withStrongHit.toDetectorStatus())
        }
    }
}
