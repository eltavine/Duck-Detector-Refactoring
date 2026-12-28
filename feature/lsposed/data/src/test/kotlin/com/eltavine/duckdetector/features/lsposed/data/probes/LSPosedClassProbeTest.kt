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

package com.eltavine.duckdetector.features.lsposed.data.probes

import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedClassProbeTest {

    private val probe = LSPosedClassProbe()

    @Test
    fun `generated Xposed resource classes report danger`() {
        val loadedClasses = setOf(
            "xposed.dummy.XResourcesSuperClass",
            "xposed.dummy.XTypedArraySuperClass",
        )

        val result = probe.evaluate(candidateLoaders = setOf(null)) { className, _ ->
            if (className in loadedClasses) Any::class.java else throw ClassNotFoundException(className)
        }

        val signal = result.signals.single()
        assertEquals(2, result.hitCount)
        assertEquals("class_xposed_resources", signal.id)
        assertEquals("Xposed resource classes", signal.label)
        assertEquals(LSPosedSignalSeverity.DANGER, signal.severity)
        assertEquals(
            "xposed.dummy.XResourcesSuperClass\nxposed.dummy.XTypedArraySuperClass",
            signal.detail,
        )
    }

    @Test
    fun `missing generated Xposed resource classes stay clear`() {
        val result = probe.evaluate(candidateLoaders = setOf(null)) { className, _ ->
            throw ClassNotFoundException(className)
        }

        assertTrue(result.signals.isEmpty())
        assertEquals(0, result.hitCount)
    }
}
