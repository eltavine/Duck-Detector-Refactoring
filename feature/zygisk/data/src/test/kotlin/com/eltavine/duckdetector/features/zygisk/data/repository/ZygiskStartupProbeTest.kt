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

package com.eltavine.duckdetector.features.zygisk.data.repository

import com.eltavine.duckdetector.capability.helperprocess.data.startup.StartupIoCounters
import com.eltavine.duckdetector.capability.helperprocess.data.startup.StartupIoPair
import com.eltavine.duckdetector.capability.helperprocess.data.startup.StartupIoSample
import com.eltavine.duckdetector.features.zygisk.data.startup.toZygiskStartupIo
import com.eltavine.duckdetector.features.zygisk.domain.ProviderRuleState
import com.eltavine.duckdetector.features.zygisk.domain.StartupIoState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskProviderObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ZygiskStartupProbeTest {
    private val image = "google/sdk_gphone64_arm64/emu64a:15/AE3A.240806.043/12960925:userdebug/dev-keys"
    private val kernel = "6.6.30-android15-8-gdd9c02ccfe27-ab11987101-4k"
    private val socket = ZygiskProviderObservation(
        true, false, ProviderRuleState.INVALID_CONTEXT, ProviderRuleState.ALLOWED,
    )
    private val batch = StartupIoSample(
        pairs = listOf(141, 157, 180).map { length ->
            StartupIoPair(
                StartupIoCounters(51, 25, wchar = 1818, nameBytes = 45),
                StartupIoCounters(35, 19, wchar = 1332L + length, nameBytes = length),
            )
        },
        kernel = kernel,
    )

    @Test fun `calibrated comparison uses measured lengths and publishes a single indirect warning`() {
        val result = batch.toZygiskStartupIo(image, false)
        assertEquals(StartupIoState.NAME_RESPONSE, result.state)
        val method = result.method(socket)
        assertEquals(ZygiskMethodOutcome.WARNING, method.outcome)
        assertTrue(method.summary.contains("ReZygisk hint"))
        assertTrue(method.detail.contains("16 / 16, 23 / 23"))
        assertTrue(method.detail.contains("180 wins"))
        val signal = requireNotNull(method.startupSignal())
        assertEquals(ZygiskSignalSeverity.WARNING, signal.severity)
        assertEquals(false, signal.direct)
        assertEquals("Name-dependent writes", result.method(ZygiskProviderObservation()).summary)
    }

    @Test fun `attribution failures explain why only the live behavior was reported`() {
        val result = batch.toZygiskStartupIo(image, false)
        val unrequested = ZygiskProviderObservation()
        assertEquals(ZygiskMethodOutcome.SUPPORT, unrequested.method().outcome)
        for ((context, reason) in listOf(
            unrequested to "not requested",
            socket.copy(bridgePrefix = null) to "incomplete",
            socket.copy(unshareLock = ProviderRuleState.CONFLICT) to "disagreed",
            socket.copy(bridgePrefix = true) to "Multiple provider",
            socket.copy(zygiskSocket = ProviderRuleState.DENIED) to "No provider configuration",
        )) {
            val method = result.method(context)
            assertEquals(ZygiskMethodOutcome.WARNING, method.outcome)
            assertEquals("Name-dependent writes", method.summary)
            assertTrue(method.detail.contains(reason))
        }
    }

    @Test fun `repeated ordinary scans can change byte level without affecting the isolated response`() {
        val neo = batch.copy(pairs = batch.pairs.map {
            StartupIoPair(
                it.ordinary.copy(syscw = 27, wchar = 2595),
                it.isolated.copy(syscw = 20, wchar = 1327),
            )
        }).toZygiskStartupIo(image, false)
        assertEquals(StartupIoState.SHORT_WRITES, neo.state)
        assertTrue(neo.method(socket).summary.contains("NeoZygisk hint"))
        val bridge = socket.copy(bridgePrefix = true, zygiskSocket = ProviderRuleState.DENIED)
        assertTrue(neo.method(bridge).detail.contains("inconsistent"))
    }

    @Test fun `unmatched build kernel and debuggable host keep raw values without scoring`() {
        for (value in listOf(
            batch.toZygiskStartupIo(image, true), batch.toZygiskStartupIo("other", false),
            batch.copy(kernel = "other").toZygiskStartupIo(image, false),
        )) {
            assertEquals(StartupIoState.UNCALIBRATED, value.state)
            assertEquals(ZygiskMethodOutcome.SUPPORT, value.method(socket).outcome)
            assertTrue(value.method(socket).detail.contains("141"))
            assertNull(value.method(socket).startupSignal())
        }
    }

    @Test fun `a new boot can move all absolute counters without changing a name response`() {
        val shifted = batch.copy(pairs = batch.pairs.map {
            it.copy(
                ordinary = it.ordinary.copy(syscr = 68, syscw = 30, wchar = 2152),
                isolated = it.isolated.copy(syscr = 52, syscw = 24, wchar = 1666L + it.isolated.nameBytes),
            )
        }).toZygiskStartupIo(image, false)
        val lock = socket.copy(unshareLock = ProviderRuleState.ALLOWED, zygiskSocket = ProviderRuleState.INVALID_CONTEXT)
        assertEquals(StartupIoState.NAME_RESPONSE, shifted.state)
        assertEquals("Name-dependent writes · Zygisk Next hint", shifted.method(lock).summary)
    }

    @Test fun `both unmodified ordinary byte levels are supported and a third is inconclusive`() {
        for ((writes, bytes, expected) in listOf(
            Triple(20L, 1752L, StartupIoState.NO_MATCH),
            Triple(23L, 2595L, StartupIoState.NO_MATCH),
            Triple(22L, 2300L, StartupIoState.INCONCLUSIVE),
            // Both coordinates occur separately, but this residual only
            // occurred at 22–23 writes in the unmodified panel.
            Triple(20L, 2571L, StartupIoState.INCONCLUSIVE),
            Triple(23L, 1776L, StartupIoState.INCONCLUSIVE),
        )) {
            val sample = batch.copy(pairs = batch.pairs.map {
                it.copy(
                    ordinary = it.ordinary.copy(syscw = writes, wchar = bytes),
                    isolated = it.isolated.copy(syscw = 16, wchar = 1327),
                )
            }).toZygiskStartupIo(image, false)
            assertEquals(expected, sample.state)
            assertNull(sample.method(socket).startupSignal())
        }
    }

    @Test fun `one role just outside the held out controls remains inconclusive without a warning`() {
        val ordinary = listOf(23L, 24L, 24L) to listOf(16L, 16L, 15L)
        val isolated = listOf(22L, 23L, 22L) to listOf(16L, 18L, 15L)
        for ((normal, sandbox) in listOf(ordinary, isolated)) {
            val live = batch.copy(pairs = batch.pairs.mapIndexed { i, pair ->
                StartupIoPair(
                    pair.ordinary.copy(syscw = normal[i], wchar = 2411L + 8 * normal[i]),
                    pair.isolated.copy(syscw = sandbox[i], wchar = 1199L + 8 * sandbox[i]),
                )
            }).toZygiskStartupIo(image, false)
            assertEquals(StartupIoState.INCONCLUSIVE, live.state)
            assertEquals(ZygiskMethodOutcome.SUPPORT, live.method(socket).outcome)
            assertNull(live.method(socket).startupSignal())
        }
    }

    @Test fun `a perfect name response and full rank separation still require clearing the live boundary`() {
        val sample = batch.copy(pairs = batch.pairs.mapIndexed { i, pair ->
            val normal = listOf(24L, 25L, 25L)[i]
            val isolated = listOf(21L, 20L, 19L)[i]
            pair.copy(
                ordinary = pair.ordinary.copy(syscw = normal, wchar = 1618L + 8 * normal),
                isolated = pair.isolated.copy(syscw = isolated, wchar = 1180L + 8 * isolated + pair.isolated.nameBytes),
            )
        }).toZygiskStartupIo(image, false)
        val comparison = requireNotNull(sample.ordinaryComparison)
        assertEquals(1.0, comparison.rank, 0.0)
        assertEquals(24L, comparison.boundary)
        assertEquals(comparison.minimum, comparison.boundary)
        assertEquals(StartupIoState.INCONCLUSIVE, sample.state)
        assertNull(sample.method(socket).startupSignal())
    }

    @Test fun `errors and missing bytes retain the observation without claiming a clean method`() {
        val failed = batch.copy(error = "permission denied").toZygiskStartupIo(image, false)
        assertTrue(failed.method(socket).detail.contains("permission denied"))
        val missing = batch.copy(pairs = batch.pairs.map {
            it.copy(ordinary = it.ordinary.copy(wchar = null))
        }).toZygiskStartupIo(image, false)
        assertEquals(StartupIoState.UNAVAILABLE, missing.state)
        assertEquals(ZygiskMethodOutcome.SUPPORT, missing.method(socket).outcome)
        assertNull(missing.method(socket).startupSignal())
    }
}
