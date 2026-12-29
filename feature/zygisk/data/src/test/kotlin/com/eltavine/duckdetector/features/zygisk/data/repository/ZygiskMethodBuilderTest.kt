// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.zygisk.data.repository

import com.eltavine.duckdetector.features.zygisk.data.fdtrap.ZygiskFdTrapDetectionResult
import com.eltavine.duckdetector.features.zygisk.data.fdtrap.ZygiskFdTrapNativeBridge
import com.eltavine.duckdetector.features.zygisk.data.native.ZygiskNativeSnapshot
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskFdTrapDetailKind
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSemantic
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSummaryKey
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ZygiskMethodBuilderTest {

    private fun cleanFdTrap(): ZygiskFdTrapDetectionResult =
        ZygiskFdTrapDetectionResult.fromResultCode(
            resultCode = ZygiskFdTrapNativeBridge.RESULT_CLEAN,
            detail = "Clean fd trap",
        )

    @Test
    fun `pthread key residue marks method, native snapshot, and heuristic summary as warning`() {
        val snapshot = ZygiskNativeSnapshot(
            available = true,
            heapAvailable = true,
            tracerPid = 0,
            atexitTable = ZygiskAtexitObservation(
                state = ZygiskAtexitState.COLLECTED,
                entries = 12,
                detail = "Read 12 exit handlers.",
            ),
            pthreadKeyTable = ZygiskPthreadKeyObservation(
                state = ZygiskPthreadKeyState.COLLECTED,
                activeKeys = 4,
                deletedKeys = 1,
                staleUnmappedDestructors = 1,
                detail = "Read Bionic pthread_key table (130 slots).",
            ),
        )

        val methods = buildZygiskMethods(cleanFdTrap(), snapshot).associateBy { it.method }

        val pthreadMethod = methods.getValue(ZygiskMethod.PTHREAD_KEY_DESTRUCTORS)
        assertEquals(ZygiskMethodOutcome.WARNING, pthreadMethod.outcome)
        assertEquals("Residue observed", pthreadMethod.summary)
        assertTrue(pthreadMethod.detail.contains("stale unmapped destructors: 1"))

        assertEquals(ZygiskMethodOutcome.WARNING, methods.getValue(ZygiskMethod.NATIVE_SNAPSHOT).outcome)
        assertEquals(ZygiskMethodOutcome.WARNING, methods.getValue(ZygiskMethod.SOLIST_ATEXIT_HEAP).outcome)
        assertEquals(ZygiskMethodOutcome.CLEAN, methods.getValue(ZygiskMethod.ATEXIT_HANDLERS).outcome)
    }

    @Test
    fun `unsupported or partial pthread key state stays support and atexit reports unmapped count`() {
        val snapshot = ZygiskNativeSnapshot(
            available = true,
            heapAvailable = true,
            tracerPid = 0,
            atexitTable = ZygiskAtexitObservation(
                state = ZygiskAtexitState.COLLECTED,
                entries = 10,
                unmappedCallbacks = 2,
                detail = "Read 10 exit handlers.",
            ),
            pthreadKeyTable = ZygiskPthreadKeyObservation(
                state = ZygiskPthreadKeyState.UNSUPPORTED,
                detail = "Libc local pthread_key table symbol is missing or incompatible.",
            ),
        )

        val methods = buildZygiskMethods(cleanFdTrap(), snapshot).associateBy { it.method }

        val pthreadMethod = methods.getValue(ZygiskMethod.PTHREAD_KEY_DESTRUCTORS)
        assertEquals(ZygiskMethodOutcome.SUPPORT, pthreadMethod.outcome)
        assertEquals("Unsupported", pthreadMethod.summary)

        val atexitMethod = methods.getValue(ZygiskMethod.ATEXIT_HANDLERS)
        assertEquals(ZygiskMethodOutcome.WARNING, atexitMethod.outcome)
        assertEquals("Residue observed", atexitMethod.summary)
        assertTrue(atexitMethod.detail.contains("unmapped callbacks: 2"))
    }
    @Test
    fun `SIMD locator alone stays clean and descriptor evidence is a warning`() {
        val benign = ZygiskSimdStackObservation(
            ZygiskSimdStackState.COLLECTED, 1, 0,
        )
        for ((observation, expected) in listOf(
            benign to ZygiskMethodOutcome.CLEAN,
            benign.copy(descriptors = 1) to ZygiskMethodOutcome.WARNING,
            benign.copy(state = ZygiskSimdStackState.LOCATOR_NOT_OBSERVED, locators = 0) to ZygiskMethodOutcome.SUPPORT,
        )) {
            val methods = buildZygiskMethods(cleanFdTrap(), ZygiskNativeSnapshot(simdStack = observation))
            assertEquals(expected, methods.single { it.method == ZygiskMethod.SIMD_STACK_RESIDUE }.outcome)
        }
    }

    @Test
    fun `fd trap method semantic carries typed detail while canonical method text stays english`() {
        val canonical = "fstat returned EBADF. The trap descriptor was already closed in the specialized child process."
        val detection = ZygiskFdTrapDetectionResult.fromResultCode(
            resultCode = ZygiskFdTrapNativeBridge.RESULT_EBADF,
            detail = canonical,
            detailKind = ZygiskFdTrapDetailKind.VERIFY_EBADF,
        )

        val method = buildZygiskMethods(detection, ZygiskNativeSnapshot())
            .single { it.method == ZygiskMethod.CROSS_PROCESS_FD_TRAP }

        assertEquals(ZygiskMethodOutcome.DETECTED, method.outcome)
        assertEquals("Closed during specialization", method.summary)
        assertEquals(canonical, method.detail)
        val semantic = method.copySemantic as ZygiskMethodSemantic.FdTrap
        assertEquals(ZygiskMethodSummaryKey.FD_CLOSED_DURING_SPECIALIZATION, semantic.summaryKey)
        assertEquals(canonical, semantic.detail)
        assertEquals(ZygiskFdTrapDetailKind.VERIFY_EBADF, semantic.detailKind)
        assertEquals("", semantic.detailParameter)
    }
}
