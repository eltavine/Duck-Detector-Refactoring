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

package com.eltavine.duckdetector.features.dangerousapps.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HmaInputMethodVisibilityPolicyTest {
    private val ime = HmaInputMethodSelection("com.example.keyboard/.InputMethod", "com.example.keyboard")
    private val stableMissing = HmaInputMethodVisibilityObservation(
        selected = ime,
        registeredPackages = setOf(ime.packageName),
        packageInfoOutcome = HmaCallOutcome.NAME_NOT_FOUND,
        selectedAfter = ime,
        registeredPackagesAfter = setOf(ime.packageName),
    )

    private fun evaluate(observation: HmaInputMethodVisibilityObservation?) =
        HmaInputMethodVisibilityPolicy.evaluate(DangerousPackageVisibility.FULL, observation)

    private fun assertState(expected: HmaCheckState, result: HmaBehaviorCheck) {
        assertEquals(HmaCheckKind.INPUT_METHOD_PACKAGE_VISIBILITY, result.kind)
        assertEquals(expected, result.state)
        if (expected != HmaCheckState.INCONSISTENT) assertTrue(result.packages.isEmpty())
        assertTrue(result.uids.isEmpty())
    }

    @Test fun `a stable registered default IME supports evidence beyond catalog packages`() {
        assertFalse(DangerousAppsCatalog.targets.any { it.packageName == ime.packageName })

        val result = evaluate(stableMissing)

        assertState(HmaCheckState.INCONSISTENT, result)
        assertEquals(listOf(ime.packageName), result.packages)
    }

    @Test fun `a visible selected and registered IME needs no after observations`() {
        val result = evaluate(HmaInputMethodVisibilityObservation(
            selected = ime,
            registeredPackages = setOf(ime.packageName),
            packageInfoOutcome = HmaCallOutcome.RETURNED,
        ))

        assertState(HmaCheckState.CONSISTENT, result)
    }

    @Test fun `changing the selected component invalidates absence even within one package`() {
        for (changed in listOf(
            ime.copy(componentName = "${ime.packageName}/.AnotherInputMethod"),
            HmaInputMethodSelection("com.example.otherkeyboard/.InputMethod", "com.example.otherkeyboard"),
            null,
        )) {
            assertState(HmaCheckState.INCONCLUSIVE, evaluate(stableMissing.copy(selectedAfter = changed)))
        }
    }

    @Test fun `uncollected initial or confirmation sources never become clean results`() {
        val incomplete = listOf(
            null,
            stableMissing.copy(registeredPackages = null),
            stableMissing.copy(packageInfoOutcome = null),
            stableMissing.copy(registeredPackagesAfter = null),
        )
        for (observation in incomplete) {
            assertState(HmaCheckState.UNAVAILABLE, evaluate(observation))
        }
    }

    @Test fun `an absent default selection or registration does not prove a hidden package`() {
        for (observation in listOf(
            stableMissing.copy(selected = null),
            stableMissing.copy(registeredPackages = setOf("com.example.otherkeyboard")),
            stableMissing.copy(registeredPackagesAfter = emptySet()),
        )) {
            assertState(HmaCheckState.INCONCLUSIVE, evaluate(observation))
        }
    }

    @Test fun `ordinary visibility restrictions veto even otherwise complete evidence`() {
        for ((visibility, state) in listOf(
            DangerousPackageVisibility.RESTRICTED to HmaCheckState.PERMISSION_LIMITED,
            DangerousPackageVisibility.UNKNOWN to HmaCheckState.UNAVAILABLE,
        )) {
            assertState(state, HmaInputMethodVisibilityPolicy.evaluate(visibility, stableMissing))
            assertState(state, HmaInputMethodVisibilityPolicy.evaluate(visibility))
        }
    }

    @Test fun `explicit collection failures discard otherwise positive evidence`() {
        assertState(HmaCheckState.UNAVAILABLE,
            evaluate(stableMissing.copy(failure = HmaInputMethodFailure(
                permissionDenied = false, detail = "Registration read failed"))))
        assertState(HmaCheckState.PERMISSION_LIMITED,
            evaluate(stableMissing.copy(failure = HmaInputMethodFailure(
                permissionDenied = true, detail = "Permission denied"))))
        assertState(HmaCheckState.PERMISSION_LIMITED,
            evaluate(stableMissing.copy(failure = HmaInputMethodFailure(
                permissionDenied = true, detail = "Registration read denied"))))
    }

    @Test fun `failed package queries are distinguished from confirmed package absence`() {
        assertState(HmaCheckState.PERMISSION_LIMITED,
            evaluate(stableMissing.copy(packageInfoOutcome = HmaCallOutcome.SECURITY_EXCEPTION)))
        for (outcome in listOf(HmaCallOutcome.FAILED, HmaCallOutcome.UNAVAILABLE)) {
            assertState(HmaCheckState.UNAVAILABLE, evaluate(stableMissing.copy(packageInfoOutcome = outcome)))
        }
    }
}
