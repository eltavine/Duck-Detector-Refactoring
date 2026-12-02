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

package com.eltavine.duckdetector.features.dangerousapps.data.probes.hma

import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsCatalog
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBehaviorCheck
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCallOutcome
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaInputMethodSelection
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import kotlin.coroutines.cancellation.CancellationException

class HmaInputMethodVisibilityProbeTest {
    private val ime = HmaInputMethodSelection("com.example.keyboard/.InputMethod", "com.example.keyboard")
    private val missingTrace = listOf("selected:1", "registered:1", "packageInfo:${ime.packageName}",
        "selected:2", "registered:2")

    private inner class Calls : HmaInputMethodPlatform {
        val trace = mutableListOf<String>()
        var selections: List<HmaInputMethodSelection?> = listOf(ime)
        var registrations: List<Set<String>> = listOf(setOf(ime.packageName))
        var outcome = HmaCallOutcome.NAME_NOT_FOUND
        var onCall: (String) -> Unit = {}
        private var selectionReads = 0
        private var registrationReads = 0

        override fun selected(): HmaInputMethodSelection? {
            val index = selectionReads++
            return read("selected:${index + 1}", selections.getOrElse(index) { selections.last() })
        }

        override fun registeredPackages(): Set<String> {
            val index = registrationReads++
            return read("registered:${index + 1}", registrations.getOrElse(index) { registrations.last() })
        }

        override fun packageInfo(packageName: String): HmaCallOutcome = read("packageInfo:$packageName", outcome)

        private fun <T> read(step: String, value: T): T {
            trace += step
            onCall(step)
            return value
        }
    }

    private fun assertState(expected: HmaCheckState, result: HmaBehaviorCheck) {
        assertEquals(HmaCheckKind.INPUT_METHOD_PACKAGE_VISIBILITY, result.kind)
        assertEquals(expected, result.state)
        if (expected != HmaCheckState.INCONSISTENT) assertTrue(result.packages.isEmpty())
        assertTrue(result.uids.isEmpty())
    }

    @Test fun `a stable registered IME missing from package manager is evidence outside the catalog`() = runTest {
        val calls = Calls()
        assertFalse(DangerousAppsCatalog.targets.any { it.packageName == ime.packageName })

        val result = HmaInputMethodVisibilityProbe(calls).run(DangerousPackageVisibility.FULL)

        assertState(HmaCheckState.INCONSISTENT, result)
        assertEquals(listOf(ime.packageName), result.packages)
        assertEquals(missingTrace, calls.trace)
    }

    @Test fun `a visible selected and registered IME needs one package query`() = runTest {
        val calls = Calls().apply { outcome = HmaCallOutcome.RETURNED }

        val result = HmaInputMethodVisibilityProbe(calls).run(DangerousPackageVisibility.FULL)

        assertState(HmaCheckState.CONSISTENT, result)
        assertEquals(missingTrace.take(3), calls.trace)
    }

    @Test fun `another registered keyboard does not validate the selected IME`() = runTest {
        val calls = Calls().apply { registrations = listOf(setOf("com.example.otherkeyboard")) }

        val result = HmaInputMethodVisibilityProbe(calls).run(DangerousPackageVisibility.FULL)

        assertState(HmaCheckState.INCONCLUSIVE, result)
        assertEquals(missingTrace.take(2), calls.trace)
    }

    @Test fun `an absent selection does not query registration or package manager`() = runTest {
        val calls = Calls().apply { selections = listOf(null) }

        val result = HmaInputMethodVisibilityProbe(calls).run(DangerousPackageVisibility.FULL)

        assertState(HmaCheckState.INCONCLUSIVE, result)
        assertEquals(missingTrace.take(1), calls.trace)
    }

    @Test fun `changed or cleared IME components invalidate a missing package observation`() = runTest {
        val changedSelections = listOf(
            HmaInputMethodSelection("com.example.otherkeyboard/.InputMethod", "com.example.otherkeyboard"),
            ime.copy(componentName = "${ime.packageName}/.AnotherInputMethod"),
            null,
        )
        for (changed in changedSelections) {
            val calls = Calls().apply { selections = listOf(ime, changed) }

            val result = HmaInputMethodVisibilityProbe(calls).run(DangerousPackageVisibility.FULL)

            assertState(HmaCheckState.INCONCLUSIVE, result)
            assertEquals(missingTrace.take(4), calls.trace)
        }
    }

    @Test fun `registration disappearing during confirmation invalidates a missing package observation`() = runTest {
        val calls = Calls().apply { registrations = listOf(setOf(ime.packageName), emptySet()) }

        val result = HmaInputMethodVisibilityProbe(calls).run(DangerousPackageVisibility.FULL)

        assertState(HmaCheckState.INCONCLUSIVE, result)
        assertEquals(missingTrace, calls.trace)
    }

    @Test fun `only full package visibility starts platform collection`() = runTest {
        for ((visibility, state) in listOf(
            DangerousPackageVisibility.RESTRICTED to HmaCheckState.PERMISSION_LIMITED,
            DangerousPackageVisibility.UNKNOWN to HmaCheckState.UNAVAILABLE,
        )) {
            val calls = Calls()

            assertState(state, HmaInputMethodVisibilityProbe(calls).run(visibility))
            assertTrue(calls.trace.isEmpty())
        }
    }

    @Test fun `permission denial at any source remains an explicit limitation`() = runTest {
        for ((index, step) in missingTrace.withIndex()) {
            val calls = Calls().apply { onCall = { if (it == step) throw SecurityException("denied") } }

            val result = HmaInputMethodVisibilityProbe(calls).run(DangerousPackageVisibility.FULL)

            assertState(HmaCheckState.PERMISSION_LIMITED, result)
            assertEquals(missingTrace.take(index + 1), calls.trace)
        }
    }

    @Test fun `ordinary and linkage failures at any source preserve unavailable coverage`() = runTest {
        for (cause in listOf(IllegalStateException("failed"), LinkageError("missing API"))) {
            for ((index, step) in missingTrace.withIndex()) {
                val calls = Calls().apply { onCall = { if (it == step) throw cause } }

                val result = HmaInputMethodVisibilityProbe(calls).run(DangerousPackageVisibility.FULL)

                assertState(HmaCheckState.UNAVAILABLE, result)
                assertEquals(missingTrace.take(index + 1), calls.trace)
            }
        }
    }

    @Test fun `package query failures are not treated as package absence`() = runTest {
        for ((outcome, state) in listOf(
            HmaCallOutcome.SECURITY_EXCEPTION to HmaCheckState.PERMISSION_LIMITED,
            HmaCallOutcome.FAILED to HmaCheckState.UNAVAILABLE,
            HmaCallOutcome.UNAVAILABLE to HmaCheckState.UNAVAILABLE,
        )) {
            val calls = Calls().apply { this.outcome = outcome }

            val result = HmaInputMethodVisibilityProbe(calls).run(DangerousPackageVisibility.FULL)

            assertState(state, result)
            assertEquals(missingTrace.take(3), calls.trace)
        }
    }

    @Test fun `cancellation thrown at any source escapes unchanged`() = runTest {
        for ((index, step) in missingTrace.withIndex()) {
            val cancelled = CancellationException("cancelled at $step")
            val calls = Calls().apply { onCall = { if (it == step) throw cancelled } }

            try {
                HmaInputMethodVisibilityProbe(calls).run(DangerousPackageVisibility.FULL)
                fail("Cancellation was swallowed at $step")
            } catch (actual: CancellationException) {
                assertSame(cancelled, actual)
            }
            assertEquals(missingTrace.take(index + 1), calls.trace)
        }
    }

    @Test fun `an already cancelled coroutine performs no platform reads`() = runTest {
        val calls = Calls()
        var cancellationObserved = false
        val job = launch(start = CoroutineStart.UNDISPATCHED) {
            cancel()
            try {
                HmaInputMethodVisibilityProbe(calls).run(DangerousPackageVisibility.FULL)
                fail("An already cancelled coroutine returned a result")
            } catch (_: CancellationException) {
                cancellationObserved = true
            }
        }
        job.join()

        assertTrue(cancellationObserved)
        assertTrue(calls.trace.isEmpty())
    }

    @Test fun `cancellation during any read stops before further reads or a result`() = runTest {
        for ((index, step) in missingTrace.withIndex()) {
            val calls = Calls()
            var cancellationObserved = false
            val job = launch(start = CoroutineStart.UNDISPATCHED) {
                calls.onCall = { if (it == step) cancel() }
                try {
                    HmaInputMethodVisibilityProbe(calls).run(DangerousPackageVisibility.FULL)
                    fail("Cancellation during $step returned a result")
                } catch (_: CancellationException) {
                    cancellationObserved = true
                }
            }
            job.join()

            assertTrue("Cancellation during $step", cancellationObserved)
            assertEquals(missingTrace.take(index + 1), calls.trace)
        }
    }

    @Test fun `cancellation during a successful package query prevents a clean result`() = runTest {
        val calls = Calls().apply { outcome = HmaCallOutcome.RETURNED }
        var cancellationObserved = false
        val job = launch(start = CoroutineStart.UNDISPATCHED) {
            calls.onCall = { if (it == "packageInfo:${ime.packageName}") cancel() }
            try {
                HmaInputMethodVisibilityProbe(calls).run(DangerousPackageVisibility.FULL)
                fail("Cancellation during a successful query returned a clean result")
            } catch (_: CancellationException) {
                cancellationObserved = true
            }
        }
        job.join()

        assertTrue(cancellationObserved)
        assertEquals(missingTrace.take(3), calls.trace)
    }
}
