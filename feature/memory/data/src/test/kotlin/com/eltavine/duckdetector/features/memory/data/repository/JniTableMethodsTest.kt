// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.memory.data.repository

import com.eltavine.duckdetector.features.memory.data.native.MemoryFindingCoverage
import com.eltavine.duckdetector.features.memory.data.native.MemoryNativeFinding
import com.eltavine.duckdetector.features.memory.data.native.MemoryNativeSnapshot
import com.eltavine.duckdetector.features.memory.domain.MemoryMethod
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodOutcome
import org.junit.Assert.assertEquals
import org.junit.Test

class JniTableMethodsTest {
    @Test fun missingIncompleteAndNonExecutableTablesStaySeparateFromLoaderChecks() {
        val observation = MemoryNativeFinding("LINKER", "JNI_TABLES", "tables", "LOW", "sample")
        fun methods(vararg rows: MemoryNativeFinding) = buildMemoryMethods(
            MemoryNativeSnapshot(available = true, findings = rows.toList()))
        fun outcome(vararg rows: MemoryNativeFinding) = methods(*rows).single { it.method == MemoryMethod.JNI_TABLES }.outcome
        assertEquals(MemoryMethod.entries, methods(observation).map { it.method })
        assertEquals(MemoryMethodOutcome.CLEAN, outcome(observation))
        assertEquals(MemoryMethodOutcome.SUPPORT, outcome())
        assertEquals(MemoryMethodOutcome.SUPPORT, outcome(observation.copy(severity = "unknown")))
        assertEquals(MemoryMethodOutcome.SUPPORT, outcome(observation, observation))
        val partial = observation.copy(coverage = MemoryFindingCoverage.INCOMPLETE)
        assertEquals(MemoryMethodOutcome.SUPPORT, outcome(partial))
        assertEquals(MemoryMethodOutcome.REVIEW, outcome(partial.copy(severity = "MEDIUM")))
        assertEquals(MemoryMethodOutcome.CLEAN, methods(partial).single { it.method == MemoryMethod.LOADER_VISIBILITY }.outcome)
    }
}
