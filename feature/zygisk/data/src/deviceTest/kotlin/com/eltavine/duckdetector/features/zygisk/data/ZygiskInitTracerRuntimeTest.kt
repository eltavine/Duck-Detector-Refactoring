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

package com.eltavine.duckdetector.features.zygisk.data

import android.content.pm.ApplicationInfo
import android.os.Process
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.eltavine.duckdetector.features.zygisk.data.native.ZygiskNativeBridge
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskInitTracerState
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Exercises the PID 1 crash_dump syscr side-channel under an ordinary app UID and SELinux domain. */
@RunWith(AndroidJUnit4::class)
class ZygiskInitTracerRuntimeTest {

    @Test
    fun observesInitTracerStateWithoutElevatedPermissions() {
        val domain = File("/proc/self/attr/current").readText().trimEnd('\u0000', '\n')
        assertTrue("uid=${Process.myUid()}", Process.myUid() >= 10000)
        assertTrue(domain, domain.startsWith("u:r:untrusted_app"))

        val args = InstrumentationRegistry.getArguments()
        val environment = args.getString("environment") ?: "unspecified"
        val debuggable = InstrumentationRegistry.getInstrumentation().targetContext.applicationInfo.flags and
            ApplicationInfo.FLAG_DEBUGGABLE != 0
        val bridge = ZygiskNativeBridge()

        repeat(2) { round ->
            val snapshot = bridge.collectSnapshot()
            val obs = snapshot.initTracer
            Log.i(
                "InitTracerRuntime",
                "$environment round=${round + 1} uid=${Process.myUid()} domain=$domain " +
                    "debuggable=$debuggable dumpable=${snapshot.atexitTable.dumpable} " +
                    "state=${obs.state} traced=${obs.initTracedThreads} threads=${obs.initDerivedThreads} " +
                    "baseline=${obs.untracedBaselineSyscr} tracedDelta=${obs.tracedControlDelta} " +
                    "perThread=${obs.perThreadSyscr} excess=${obs.initExcessSyscr} " +
                    "rounds=${obs.roundsConfirmed} detail=${obs.detail}",
            )
            assertTrue(snapshot.available)
            if (args.getString("expectPermissionLimited") == "true") {
                assertEquals(obs.detail, ZygiskInitTracerState.PERMISSION_DENIED, obs.state)
                assertFalse(obs.hasEvidence)
                return@repeat
            }
            assertEquals(obs.detail, ZygiskInitTracerState.EVALUATED, obs.state)
            assertTrue(obs.initDerivedThreads >= 1)
            assertTrue(obs.tracedControlDelta > 0)
            assertTrue(obs.perThreadSyscr > obs.tracedControlDelta)

            if (args.getString("expectNonDebuggable") == "true") {
                assertFalse(debuggable)
                assertEquals(0, snapshot.atexitTable.dumpable)
            }
            if (args.getString("expectNoInitTracer") == "true") {
                assertFalse(obs.toString(), obs.hasEvidence)
                assertEquals(0, obs.initTracedThreads)
            }
            if (args.getString("expectInitTracer") == "true") {
                assertTrue(obs.toString(), obs.hasEvidence)
                assertTrue(obs.initTracedThreads >= 1)
                assertTrue(snapshot.strongHitCount >= 1)
            }
        }
    }
}
