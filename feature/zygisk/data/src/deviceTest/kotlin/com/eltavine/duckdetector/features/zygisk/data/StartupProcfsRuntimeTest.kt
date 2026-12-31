// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.zygisk.data

import android.system.OsConstants
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.eltavine.duckdetector.features.zygisk.data.repository.ZygiskRepository
import com.eltavine.duckdetector.features.zygisk.domain.ProcfsTimingSample
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class StartupProcfsRuntimeTest {
    @Test fun sixFreshHelpersReturnFactorySnapshots() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val report = ZygiskRepository(context).scan()
        val io = report.startupReadDiff
        Log.i("StartupProcfs", "I/O ${io.state} ${io.detail}")
        val samples = io.plainSamples + io.appZygoteSamples + io.ordinarySamples
        for (role in listOf(io.plainSamples, io.appZygoteSamples, io.ordinarySamples)) {
            assertEquals(report.errorMessage ?: io.detail, 2, role.size)
        }
        assertEquals(6, samples.map { it.pid }.distinct().size)
        assertTrue(io.detail, samples.all { it.valid })
        assertTrue(io.detail, (io.plainSamples + io.ordinarySamples).all { it.hasEarlyIo })
        val method = report.methods.single { it.method == ZygiskMethod.STARTUP_PROCFS_TIMING }
        Log.i("StartupProcfs", method.summary + " " + method.detail.replace('\n', ' '))
        assertEquals(ZygiskMethodOutcome.SUPPORT, method.outcome)
        samples.forEach {
            assertTrue("Missing factory metadata for pid ${it.pid}", it.procfs != ProcfsTimingSample.Unavailable())
        }
        if (InstrumentationRegistry.getArguments().getString("expectMissingReference") == "true") {
            assertTrue(method.detail, samples.all {
                it.procfs == ProcfsTimingSample.ReferenceMissing(OsConstants.ENOENT)
            })
        }
    }
}
