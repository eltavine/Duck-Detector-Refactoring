package com.eltavine.duckdetector

import android.util.Log
import android.os.Build
import android.os.Process
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.eltavine.duckdetector.features.nativeroot.data.native.KernelSuSyscallTimingNativeBridge
import com.eltavine.duckdetector.features.nativeroot.data.probes.KernelSuTimingProbe
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuSyscallTimingState
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuTimingVerdict
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootReport
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootStage
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class KernelSuDualTimingRuntimeTest {
    @Test fun independentlyRunAndAggregate() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val syscall = KernelSuSyscallTimingNativeBridge().collect()
        Log.i("KsuDualTiming", "syscall: state=${syscall.state} anomalies=${syscall.anomalies}" +
            " detected=${syscall.detected} cpu=${syscall.cpu} bound=${syscall.affinityBound}" +
            " restored=${syscall.affinityRestored} frequency=${syscall.frequencyHz}" +
            " errors=${syscall.faccessatFailures}/${syscall.fchownatFailures}")
        val supported = Process.is64Bit() && Build.SUPPORTED_ABIS.firstOrNull() == "arm64-v8a"
        assertEquals(if (supported) KernelSuSyscallTimingState.MEASURED
            else KernelSuSyscallTimingState.UNSUPPORTED, syscall.state)

        // Original independent prctl experiment runs through its own bounded
        // carrier. It can be noninteractive / inconclusive; never invent a negative.
        val prctl = runBlocking { KernelSuTimingProbe(context).collect() }
        Log.i("KsuDualTiming", "prctl: collection=${prctl.collection} verdict=${prctl.verdict}" +
            " attempts=${prctl.attempts.size} detail=${prctl.detail.take(150)}")
        val report = NativeRootReport.loading().copy(
            stage = NativeRootStage.READY,
            nativeAvailable = true,
            kernelSuSyscallTiming = syscall,
            kernelSuTiming = prctl,
        )
        val expected = syscall.detected || prctl.verdict == KernelSuTimingVerdict.REPEATED_PATTERN
        Log.i("KsuDualTiming", "aggregate: danger=${report.hasDangerFindings} expected=${expected}")
        assertEquals(expected, report.hasDangerFindings)
    }
}
