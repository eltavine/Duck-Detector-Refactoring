/*
 * Copyright 2026 Duck Apps Contributor
 * SPDX-License-Identifier: Apache-2.0
 */

package com.eltavine.duckdetector.features.systemproperties.data.repository

import com.eltavine.duckdetector.capability.systemproperties.domain.PropAreaValueRead
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertiesNativeSnapshot
import com.eltavine.duckdetector.features.systemproperties.data.rules.buildPropertyRules
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodOutcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BuildPropertyOverrideTest {
    @Test
    fun `property bind mount is distinct from unrelated mounts or optional fields`() {
        assertTrue(hasPropertyOverrideMount(sequenceOf(
            "21 20 0:5 /__properties__/appcompat_override /dev/__properties__ rw shared:1 - tmpfs tmpfs rw",
        )))
        assertFalse(hasPropertyOverrideMount(sequenceOf(
            "20 1 0:5 / /dev rw - tmpfs tmpfs rw",
            "21 20 0:5 /__properties__ /dev/__properties__ rw - tmpfs tmpfs rw",
            "22 20 0:5 /__properties__/appcompat_override /other rw - tmpfs tmpfs rw",
        )))
        assertTrue(runCatching { hasPropertyOverrideMount(emptySequence()) }.isFailure)
        assertTrue(runCatching { hasPropertyOverrideMount(sequenceOf("invalid")) }.isFailure)
    }

    @Test
    fun `zygote time reload and cached derived fields do not become Build mismatches`() {
        for (state in listOf(Result.success(true), Result.failure(IllegalStateException()))) {
            val rules = buildPropertyRules(36, true).filter { it.field in setOf("Build.TIME", "Build.IS_USER") }
            val result = BuildPropertyConsistencyProbe(rules, { state }) {
                mapOf("Build.TIME" to Result.success("1795996800"), "Build.IS_USER" to Result.success("true"))
            }.inspect(snapshot())

            assertEquals(SystemPropertiesMethodOutcome.SUPPORT, result.method.outcome)
            assertFalse(result.complete)
            assertTrue(result.signals.isEmpty())
        }
    }

    @Test
    fun `native mismatch remains danger while appcompat Build checks are skipped`() {
        val rule = buildPropertyRules(36, true).single { it.field == "Build.TIME" }
        val result = BuildPropertyConsistencyProbe(listOf(rule), { Result.success(true) }) {
            mapOf(rule.field to Result.success("1795996800"))
        }.inspect(snapshot().copy(rawPropertyReads = listOf(
            PropAreaValueRead(rule.property, "build_prop", "1795996800", "1795996801"),
        )))

        assertEquals(SystemPropertiesMethodOutcome.DANGER, result.method.outcome)
        assertTrue(result.comparisons.single().nativeMismatch)
        assertFalse(result.comparisons.single().buildMismatch)
        assertFalse(result.complete)
    }

    private fun snapshot() = SystemPropertiesNativeSnapshot(
        available = true,
        rawPropertyReads = listOf(
            PropAreaValueRead("ro.build.date.utc", "build_prop", "1795996800", "1795996800"),
            PropAreaValueRead("ro.build.type", "build_prop", "userdebug", "userdebug"),
        ),
    )
}
