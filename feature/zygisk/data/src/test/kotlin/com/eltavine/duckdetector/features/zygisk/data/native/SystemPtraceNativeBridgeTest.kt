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

package com.eltavine.duckdetector.features.zygisk.data.native

import com.eltavine.duckdetector.features.zygisk.domain.IsolatedReadprocState
import com.eltavine.duckdetector.features.zygisk.domain.SystemPtraceVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class SystemPtraceNativeBridgeTest {
    private val payload = """
        API=36
        ZYGOTE_PID=250
        READPROC=1
        CALIBRATION_THREADS=8
        CALIBRATION=52
        CALIBRATION_OK=1
        BASE0=3
        BASE1=3
        TRACED0=5
        TRACED1=5
        INIT0=5
        INIT1=5
        ZYGOTE0=-1
        ZYGOTE1=-1
        ERROR=exec crash_dump: Permission denied
    """.trimIndent()

    @Test fun `completed init result survives a later zygote failure`() {
        val observation = SystemPtraceNativeBridge.parse(payload)
        assertEquals(SystemPtraceVerdict.TRACED, observation.analysis.targets[0].verdict)
        assertEquals(SystemPtraceVerdict.UNAVAILABLE, observation.analysis.targets[1].verdict)
        assertEquals("exec crash_dump: Permission denied", observation.error)
    }

    @Test fun `library or service failure remains unavailable`() {
        val observation = SystemPtraceNativeBridge.parse("FAILURE=No library\\nLoad failed")
        assertFalse(observation.collected)
        assertEquals(IsolatedReadprocState.UNKNOWN, observation.readproc)
        assertEquals("No library\nLoad failed", observation.error)
    }

    @Test fun `confirmed missing readproc blocks ptrace classification`() {
        val observation = SystemPtraceNativeBridge.parse(payload.replace("READPROC=1", "READPROC=2"))
        assertEquals(IsolatedReadprocState.MISSING, observation.readproc)
        assertEquals(0, observation.analysis.detectedCount)
        assertEquals(SystemPtraceVerdict.UNAVAILABLE, observation.analysis.targets[0].verdict)
    }

    @Test fun `getgroups failure is unknown rather than missing`() {
        val observation = SystemPtraceNativeBridge.parse(payload.replace("READPROC=1", "READPROC=0"))
        assertEquals(IsolatedReadprocState.UNKNOWN, observation.readproc)
        assertEquals(0, observation.analysis.detectedCount)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `missing readproc field is rejected`() {
        SystemPtraceNativeBridge.parse(payload.replace("READPROC=1\n", ""))
    }

    @Test(expected = IllegalArgumentException::class)
    fun `invalid readproc state is rejected`() {
        SystemPtraceNativeBridge.parse(payload.replace("READPROC=1", "READPROC=3"))
    }

    @Test fun `unconfirmed repeat calibration cannot report a hit`() {
        val observation = SystemPtraceNativeBridge.parse(payload
            .replace("CALIBRATION_OK=1", "CALIBRATION_OK=0")
            .replace("CALIBRATION=52", "CALIBRATION=45")
            .replace("INIT0=5", "INIT0=17")
            .replace("INIT1=5", "INIT1=17"))
        assertEquals(SystemPtraceVerdict.CALIBRATION_FAILED, observation.analysis.targets[0].verdict)
        assertEquals(0, observation.analysis.detectedCount)
    }

    @Test fun `first calibration sample does not imply confirmation`() {
        val observation = SystemPtraceNativeBridge.parse(payload.replace("CALIBRATION_OK=1", "CALIBRATION_OK=0"))
        assertFalse(observation.calibrationConfirmed)
        assertEquals(SystemPtraceVerdict.CALIBRATION_FAILED, observation.analysis.targets[0].verdict)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `missing control field is rejected`() {
        SystemPtraceNativeBridge.parse(payload.replace("TRACED1=5\n", ""))
    }

    @Test(expected = NumberFormatException::class)
    fun `non numeric counts are rejected`() {
        SystemPtraceNativeBridge.parse(payload.replace("BASE0=3", "BASE0=bad"))
    }
}
