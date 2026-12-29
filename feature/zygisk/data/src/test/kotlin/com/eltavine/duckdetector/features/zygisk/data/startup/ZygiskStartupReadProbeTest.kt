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

package com.eltavine.duckdetector.features.zygisk.data.startup

import android.content.ServiceConnection
import android.os.Build
import android.os.IBinder
import com.eltavine.duckdetector.capability.helperprocess.data.startup.StartupEarlyIoCapture
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.zygisk.domain.StartupReadSample
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReport
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStage
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadState
import com.eltavine.duckdetector.features.zygisk.domain.toDetectorStatus
import android.os.IInterface
import android.os.Parcel
import java.io.FileDescriptor
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ZygiskStartupReadProbeTest {

    @Before
    fun setUp() {
        StartupEarlyIoCapture.resetForTest()
    }

    @After
    fun tearDown() {
        StartupEarlyIoCapture.resetForTest()
    }

    @Test
    fun sdkHostWithDifferentFactoryCannotRaiseDirectFindingFromServiceStartup() = runTest {
        assertFalse(StartupEarlyIoCapture.hasCapturedSnapshot())
        assertEquals(-1L, StartupEarlyIoCapture.getEarlySyscr())
        assertEquals(-1L, StartupEarlyIoCapture.getEarlyRchar())
        assertNull(StartupEarlyIoCapture.getEarlyError())

        val plainCounters = StartupEarlyIoCapture.parseIoText("rchar: 4967123\nsyscr: 219\n")
        val azCounters = StartupEarlyIoCapture.parseIoText("rchar: 79105\nsyscr: 46\n")
        val ordCounters = StartupEarlyIoCapture.parseIoText("rchar: 5032849\nsyscr: 231\n")
        assertFalse(StartupEarlyIoCapture.hasCapturedSnapshot())
        assertEquals(-1L, StartupEarlyIoCapture.getEarlySyscr())
        assertEquals(-1L, StartupEarlyIoCapture.getEarlyRchar())

        val samplesByService = mapOf<Class<*>, StartupReadSample>(
            ZygiskPlainIsoReadService1::class.java to StartupReadSample(
                syscr = plainCounters.syscr,
                rchar = plainCounters.rchar,
                pid = 3101,
                earlySyscr = StartupEarlyIoCapture.getEarlySyscr(),
                earlyRchar = StartupEarlyIoCapture.getEarlyRchar(),
            ),
            ZygiskPlainIsoReadService2::class.java to StartupReadSample(
                syscr = plainCounters.syscr + 2,
                rchar = plainCounters.rchar + 16,
                pid = 3102,
                earlySyscr = StartupEarlyIoCapture.getEarlySyscr(),
                earlyRchar = StartupEarlyIoCapture.getEarlyRchar(),
            ),
            ZygiskAppZygoteReadService1::class.java to StartupReadSample(
                syscr = azCounters.syscr,
                rchar = azCounters.rchar,
                pid = 3103,
            ),
            ZygiskAppZygoteReadService2::class.java to StartupReadSample(
                syscr = azCounters.syscr - 1,
                rchar = azCounters.rchar - 8,
                pid = 3104,
            ),
            ZygiskOrdinaryReadService1::class.java to StartupReadSample(
                syscr = ordCounters.syscr,
                rchar = ordCounters.rchar,
                pid = 3105,
                earlySyscr = StartupEarlyIoCapture.getEarlySyscr(),
                earlyRchar = StartupEarlyIoCapture.getEarlyRchar(),
            ),
            ZygiskOrdinaryReadService2::class.java to StartupReadSample(
                syscr = ordCounters.syscr + 2,
                rchar = ordCounters.rchar + 16,
                pid = 3106,
                earlySyscr = StartupEarlyIoCapture.getEarlySyscr(),
                earlyRchar = StartupEarlyIoCapture.getEarlyRchar(),
            ),
        )

        val dispatcher = StandardTestDispatcher(testScheduler)
        val binder = stubBinder()
        var unbindCount = 0
        var activeService: Class<*>? = null
        val probe = ZygiskStartupReadProbe(
            transport = object : StartupReadServiceTransport {
                override fun bind(serviceClass: Class<*>, connection: ServiceConnection): Boolean {
                    activeService = serviceClass
                    connection.onServiceConnected(null, binder)
                    return true
                }

                override fun sendRequest(
                    binder: IBinder,
                    expectIsolated: Boolean,
                    onReply: (StartupReadServiceReply) -> Unit,
                ) {
                    onReply(
                        StartupReadServiceReply(
                            sample = samplesByService.getValue(activeService!!),
                            error = null,
                            earlyError = StartupEarlyIoCapture.getEarlyError(),
                        ),
                    )
                }

                override fun unbind(connection: ServiceConnection) {
                    unbindCount += 1
                }
            },
            sdkInt = Build.VERSION_CODES.Q,
            ioDispatcher = dispatcher,
        )

        val observation = probe.collect()
        assertEquals(6, unbindCount)
        assertEquals(ZygiskStartupReadState.INCONCLUSIVE, observation.state)
        assertFalse(observation.detected)
        assertTrue(observation.reducedCoverage)
        assertNull(observation.signalOrNull())
        assertEquals(ZygiskMethodOutcome.SUPPORT, observation.methodResult().outcome)

        val report = ZygiskReport.loading().copy(
            stage = ZygiskStage.READY,
            fdTrapAvailable = true,
            nativeAvailable = true,
            tracerPid = 0,
            simdStack = ZygiskSimdStackObservation(ZygiskSimdStackState.COLLECTED, 1, 0),
            atexitTable = ZygiskAtexitObservation(state = ZygiskAtexitState.COLLECTED),
            pthreadKeyTable = ZygiskPthreadKeyObservation(state = ZygiskPthreadKeyState.COLLECTED),
            startupReadDiff = observation,
        )
        assertEquals(0, report.strongHitCount)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), report.toDetectorStatus())
    }

    @Test
    fun explicitFactoryCaptureOnlyRunsForHelperProcessesAndIsIdempotent() {
        StartupEarlyIoCapture.captureIfReadHelper("com.example.host") {
            "rchar: 9999\nsyscr: 99\n"
        }
        assertFalse(StartupEarlyIoCapture.hasCapturedSnapshot())
        assertEquals(-1L, StartupEarlyIoCapture.getEarlySyscr())

        StartupEarlyIoCapture.captureIfReadHelper("com.example.host:zygisk_read_ord1") {
            "rchar: 4888408\nsyscr: 195\n"
        }
        assertTrue(StartupEarlyIoCapture.hasCapturedSnapshot())
        assertEquals(195L, StartupEarlyIoCapture.getEarlySyscr())
        assertEquals(4_888_408L, StartupEarlyIoCapture.getEarlyRchar())

        StartupEarlyIoCapture.captureIfReadHelper("com.example.host:zygisk_read_ord1") {
            "rchar: 5032849\nsyscr: 231\n"
        }
        assertEquals(195L, StartupEarlyIoCapture.getEarlySyscr())
        assertEquals(4_888_408L, StartupEarlyIoCapture.getEarlyRchar())
    }

    @Test
    fun nullBindingFailsImmediatelyWithoutTimeoutAndUnbinds() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        var unbindCount = 0
        val probe = ZygiskStartupReadProbe(
            transport = object : StartupReadServiceTransport {
                override fun bind(serviceClass: Class<*>, connection: ServiceConnection): Boolean {
                    connection.onNullBinding(null)
                    return true
                }

                override fun sendRequest(
                    binder: IBinder,
                    expectIsolated: Boolean,
                    onReply: (StartupReadServiceReply) -> Unit,
                ) = error("sendRequest should not be called on null binding")

                override fun unbind(connection: ServiceConnection) {
                    unbindCount += 1
                }
            },
            sdkInt = Build.VERSION_CODES.Q,
            ioDispatcher = dispatcher,
        )

        val observation = probe.collect()
        assertEquals(0L, testScheduler.currentTime)
        assertEquals(6, unbindCount)
        assertEquals(ZygiskStartupReadState.UNAVAILABLE, observation.state)
        assertTrue(observation.detail.contains("null binding"))
        assertFalse(observation.detail.contains("timeout"))
    }

    @Test
    fun bindingDiedFailsImmediatelyWithoutTimeoutAndUnbinds() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        var unbindCount = 0
        val probe = ZygiskStartupReadProbe(
            transport = object : StartupReadServiceTransport {
                override fun bind(serviceClass: Class<*>, connection: ServiceConnection): Boolean {
                    connection.onBindingDied(null)
                    return true
                }

                override fun sendRequest(
                    binder: IBinder,
                    expectIsolated: Boolean,
                    onReply: (StartupReadServiceReply) -> Unit,
                ) = error("sendRequest should not be called when binding died")

                override fun unbind(connection: ServiceConnection) {
                    unbindCount += 1
                }
            },
            sdkInt = Build.VERSION_CODES.Q,
            ioDispatcher = dispatcher,
        )

        val observation = probe.collect()
        assertEquals(0L, testScheduler.currentTime)
        assertEquals(6, unbindCount)
        assertEquals(ZygiskStartupReadState.UNAVAILABLE, observation.state)
        assertTrue(observation.detail.contains("binding died"))
        assertFalse(observation.detail.contains("timeout"))
    }

    @Test
    fun bindServiceFalseFailsImmediatelyWithoutTimeoutAndUnbinds() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        var unbindCount = 0
        val probe = ZygiskStartupReadProbe(
            transport = object : StartupReadServiceTransport {
                override fun bind(serviceClass: Class<*>, connection: ServiceConnection): Boolean = false

                override fun sendRequest(
                    binder: IBinder,
                    expectIsolated: Boolean,
                    onReply: (StartupReadServiceReply) -> Unit,
                ) = error("sendRequest should not be called when bindService returns false")

                override fun unbind(connection: ServiceConnection) {
                    unbindCount += 1
                }
            },
            sdkInt = Build.VERSION_CODES.Q,
            ioDispatcher = dispatcher,
        )

        val observation = probe.collect()
        assertEquals(0L, testScheduler.currentTime)
        assertEquals(6, unbindCount)
        assertEquals(ZygiskStartupReadState.UNAVAILABLE, observation.state)
        assertTrue(observation.detail.contains("bindService returned false"))
        assertFalse(observation.detail.contains("timeout"))
    }

    @Test
    fun silentServiceWaitsForDeadlineAndReportsSingleTimeoutPerHelper() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        var unbindCount = 0
        val probe = ZygiskStartupReadProbe(
            transport = object : StartupReadServiceTransport {
                override fun bind(serviceClass: Class<*>, connection: ServiceConnection): Boolean = true

                override fun sendRequest(
                    binder: IBinder,
                    expectIsolated: Boolean,
                    onReply: (StartupReadServiceReply) -> Unit,
                ) = Unit

                override fun unbind(connection: ServiceConnection) {
                    unbindCount += 1
                }
            },
            sdkInt = Build.VERSION_CODES.Q,
            queryTimeoutMs = 3_000L,
            ioDispatcher = dispatcher,
        )

        val observation = probe.collect()
        assertEquals(18_000L, testScheduler.currentTime)
        assertEquals(6, unbindCount)
        assertEquals(ZygiskStartupReadState.UNAVAILABLE, observation.state)
        for (label in listOf("plain1", "plain2", "az1", "az2", "ord1", "ord2")) {
            assertTrue(observation.detail.contains("$label: timeout"))
        }
        assertEquals(6, Regex("timeout").findAll(observation.detail).count())
    }

    @Test
    fun earlyAxisMapsToWarningAndIsolatedAxisStaysDanger() {
        val earlyObservation = com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadObservation(
            state = ZygiskStartupReadState.DETECTED,
            trigger = com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadTrigger.ORDINARY_VS_ISOLATED_EARLY,
            earlyDeltaSyscr = 8L,
            earlyDeltaReadRes = 846L,
            detail = "early diff",
        )
        assertEquals(ZygiskMethodOutcome.WARNING, earlyObservation.methodResult().outcome)
        val earlySignal = requireNotNull(earlyObservation.signalOrNull())
        assertEquals(
            com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSeverity.WARNING,
            earlySignal.severity,
        )
        assertFalse(earlySignal.direct)

        val isolatedObservation = com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadObservation(
            state = ZygiskStartupReadState.DETECTED,
            trigger = com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadTrigger.ISOLATED_VS_APP_ZYGOTE,
            deltaSyscr = 1530L,
            syscrRatio = 37.4,
            detail = "isolated diff",
        )
        assertEquals(ZygiskMethodOutcome.DETECTED, isolatedObservation.methodResult().outcome)
        val isolatedSignal = requireNotNull(isolatedObservation.signalOrNull())
        assertEquals(
            com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSeverity.DANGER,
            isolatedSignal.severity,
        )
        assertTrue(isolatedSignal.direct)
    }

    private fun stubBinder(): IBinder = object : IBinder {
        override fun getInterfaceDescriptor(): String? = null
        override fun pingBinder(): Boolean = true
        override fun isBinderAlive(): Boolean = true
        override fun queryLocalInterface(descriptor: String): IInterface? = null
        override fun dump(fd: FileDescriptor, args: Array<out String>?) = Unit
        override fun dumpAsync(fd: FileDescriptor, args: Array<out String>?) = Unit
        override fun transact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean = false
        override fun linkToDeath(recipient: IBinder.DeathRecipient, flags: Int) = Unit
        override fun unlinkToDeath(recipient: IBinder.DeathRecipient, flags: Int): Boolean = false
    }
}
