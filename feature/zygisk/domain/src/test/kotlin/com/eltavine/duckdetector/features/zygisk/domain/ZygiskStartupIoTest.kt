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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ZygiskStartupIoTest {
    private val reference = StartupReference(
        "synthetic",
        listOf(9L, 10L, 11L, 11L).map { WriteControl(it, 800 + 8 * it) },
        listOf(6L, 7L, 7L, 8L).map { WriteControl(it, 500 + 8 * it) },
    )
    private val absent = ZygiskProviderObservation(true, false, ProviderRuleState.DENIED, ProviderRuleState.INVALID_CONTEXT)
    private val bridge = absent.copy(bridgePrefix = true)
    private val lock = absent.copy(unshareLock = ProviderRuleState.ALLOWED)
    private val socket = absent.copy(zygiskSocket = ProviderRuleState.ALLOWED)

    private fun batch(
        ordinary: List<Long> = listOf(16L, 16L, 17L),
        isolated: List<Long> = listOf(10L, 10L, 11L),
        lengths: List<Int> = listOf(110, 73, 86),
        residual: (Int) -> Long = { 650L + it },
    ) = lengths.mapIndexed { i, length ->
        StartupPair(
            StartupReading(44, ordinary[i], 800 + 8 * ordinary[i], 45),
            StartupReading(36, isolated[i], residual(length) + 8 * isolated[i], length),
        )
    }

    private fun assess(pairs: List<StartupPair>) = ZygiskStartupIo(pairs, reference = reference)

    @Test fun `name response survives reordering and eight byte noise without a provider property`() {
        val result = assess(batch())
        assertEquals(StartupIoState.NAME_RESPONSE, result.state)
        assertEquals(listOf(StartupStep(13, 13), StartupStep(24, 24)), result.steps)
        assertEquals(1.0, result.isolatedComparison!!.rank, 0.0)
        assertEquals(12, result.ordinaryComparison!!.wins)
        assertTrue(result.hasEvidence)
        assertNull(result.candidate(absent))
        assertEquals(ProviderFamily.MAGISK, result.candidate(bridge))
        assertEquals(ProviderFamily.NEXT, result.candidate(lock))
        assertEquals(ProviderFamily.RE, result.candidate(socket))
    }

    @Test fun `socket rule also occurs with flat short writes but a rule alone cannot identify Neo`() {
        val short = assess(batch { 485L })
        assertEquals(StartupIoState.SHORT_WRITES, short.state)
        assertEquals(ProviderFamily.NEO, short.candidate(socket))
        assertNull(short.candidate(bridge))
        assertNull(short.candidate(lock))
        for (level in listOf(500L, 520L)) {
            val flat = assess(batch { level })
            assertEquals(StartupIoState.INCONCLUSIVE, flat.state)
            assertNull(flat.candidate(socket))
        }
    }

    @Test fun `ordinary spread changes the isolated boundary for the same isolated measurements`() {
        val stable = assess(batch())
        val variable = assess(batch(ordinary = listOf(14L, 16L, 18L)))
        assertEquals(8L, stable.isolatedComparison!!.boundary)
        assertEquals(10L, variable.isolatedComparison!!.boundary)
        assertEquals(StartupIoState.INCONCLUSIVE, variable.state)
        assertEquals(1.0, variable.isolatedComparison.rank, 0.0)
        assertFalse(variable.hasEvidence)
    }

    @Test fun `two roles must separate from their own controls and ties get half credit`() {
        val pairs = batch(ordinary = listOf(10, 10, 10), isolated = listOf(7, 7, 7)) { 500 }
        val normal = assess(pairs)
        assertEquals(StartupIoState.NO_MATCH, normal.state)
        assertNull(normal.candidate(socket))
        val stats = normal.isolatedComparison!!
        assertEquals(3, stats.wins)
        assertEquals(6, stats.ties)
        assertEquals(0.5, stats.rank, 0.0)
        val tie = assess(batch(isolated = listOf(8, 10, 10)))
        assertEquals(StartupIoState.INCONCLUSIVE, tie.state)
        assertEquals(StartupIoState.INCONCLUSIVE, assess(batch(ordinary = listOf(11, 12, 13)) { 485 }).state)
        val shifted = reference.copy(isolated = reference.isolated.map { it.copy(writes = it.writes + 5) })
        assertFalse(ZygiskStartupIo(batch(), reference = shifted).hasEvidence)
    }

    @Test fun `repeated lengths mixed steps and drifting ordinary controls withhold attribution`() {
        val noisy = batch().toMutableList()
        noisy[0] = noisy[0].copy(ordinary = noisy[0].ordinary.copy(writtenBytes = 1220))
        for (pairs in listOf(noisy, batch(lengths = listOf(4, 4, 7)), batch { if (it == 86) 643L else 650L + it })) {
            val result = assess(pairs)
            assertEquals(StartupIoState.INCONCLUSIVE, result.state)
            assertTrue(result.limited)
            assertNull(result.candidate(lock))
        }
    }

    @Test fun `incomplete and contradictory policy can never name a provider`() {
        val result = assess(batch())
        for (configuration in listOf(
            ZygiskProviderObservation(), socket.copy(unshareLock = ProviderRuleState.CONFLICT),
            bridge.copy(zygiskSocket = ProviderRuleState.UNAVAILABLE), lock.copy(bridgePrefix = true),
            socket.copy(policyError = "untrusted"), lock.copy(bridgePrefix = null),
        )) assertNull(result.candidate(configuration))
        assertTrue(result.hasEvidence)
    }

    @Test fun `availability and calibration are distinct and invalid input never matches`() {
        val pairs = batch()
        assertEquals(StartupIoState.UNSUPPORTED, ZygiskStartupIo(emptyList(), supported = false).state)
        assertEquals(StartupIoState.UNCALIBRATED, ZygiskStartupIo(pairs).state)
        val reading = pairs.first().isolated
        for (bad in listOf(
            reading.copy(writtenBytes = null), reading.copy(writes = Long.MAX_VALUE),
            reading.copy(writtenBytes = Long.MAX_VALUE), reading.copy(reads = -1), reading.copy(nameBytes = 0),
        )) {
            val broken = pairs.drop(1) + pairs.first().copy(isolated = bad)
            assertEquals(StartupIoState.UNAVAILABLE, assess(broken).state)
        }
        val collapsed = reference.copy(ordinary = List(4) { WriteControl(1, 5) })
        for (bad in listOf(
            ZygiskStartupIo(pairs, "timeout", reference = reference),
            ZygiskStartupIo(pairs, reference = collapsed), assess(pairs.dropLast(1)),
        )) {
            assertEquals(StartupIoState.UNAVAILABLE, bad.state)
            assertTrue(bad.limited)
            assertNull(bad.candidate(bridge))
        }
    }
}
