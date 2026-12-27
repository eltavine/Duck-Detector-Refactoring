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

package com.eltavine.duckdetector.capability.selinuxpolicy.data

import android.content.ServiceConnection
import android.os.IBinder
import android.os.IInterface
import android.os.Parcel
import java.io.FileDescriptor
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class SelinuxIsolatedProbeSessionTest {

    private class FakeBinder : IBinder {
        override fun getInterfaceDescriptor(): String? = null
        override fun isBinderAlive(): Boolean = true
        override fun pingBinder(): Boolean = true
        override fun queryLocalInterface(descriptor: String): IInterface? = null
        override fun transact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean = true
        override fun linkToDeath(recipient: IBinder.DeathRecipient, flags: Int) = Unit
        override fun unlinkToDeath(recipient: IBinder.DeathRecipient, flags: Int): Boolean = true
        override fun dump(fd: FileDescriptor, args: Array<String>?) = Unit
        override fun dumpAsync(fd: FileDescriptor, args: Array<String>?) = Unit
    }

    private val complete = SelinuxIsolatedProbeSnapshot(
        available = true,
        state = SelinuxIsolatedProbeState.COMPLETE,
        uid = 1099123,
        context = "u:r:isolated_app:s0:c512,c768",
        tracerPid = 0,
        dataDir = "/data/user/10/com.eltavine.duckdetector",
        statRet = 0,
        statErrno = 0,
        enforceState = SelinuxIsolatedEnforceState.NONZERO,
        enforceValue = 1,
    )
    private val completeRaw = SelinuxIsolatedProbePayloadCodec.encode(complete)
    private val directExecutor = Executor { it.run() }

    private fun session(
        bind: (ServiceConnection, Executor) -> Boolean,
        unbind: (ServiceConnection) -> Unit,
        call: (IBinder) -> String = { completeRaw },
        probeExecutor: Executor = directExecutor,
        probeInFlight: AtomicBoolean = AtomicBoolean(false),
        timeoutMs: Long = 1_000L,
        bindAttempts: Int = 2,
    ) = SelinuxIsolatedProbeSession(
        bind = bind,
        unbind = unbind,
        call = call,
        callbackExecutor = directExecutor,
        probeExecutor = probeExecutor,
        probeInFlight = probeInFlight,
        timeoutMs = timeoutMs,
        bindAttempts = bindAttempts,
    )

    @Test
    fun `bind failure returns failure without unbinding`() = runTest {
        var unbindCount = 0
        val result = session(
            bind = { _, _ -> false },
            unbind = { unbindCount++ },
        ).collect()
        assertFalse(result.available)
        assertTrue(result.reason.orEmpty().contains("could not be bound"))
        assertEquals(0, unbindCount)
    }

    @Test
    fun `null binder and null binding report failure and unbind`() = runTest {
        var unbindCount = 0
        val nullBinder = session(
            bind = { connection, _ ->
                connection.onServiceConnected(null, null)
                true
            },
            unbind = { unbindCount++ },
        ).collect()
        assertFalse(nullBinder.available)
        assertTrue(nullBinder.reason.orEmpty().contains("null Binder"))
        assertEquals(1, unbindCount)

        val nullBinding = session(
            bind = { connection, _ ->
                connection.onNullBinding(null)
                true
            },
            unbind = { unbindCount++ },
        ).collect()
        assertFalse(nullBinding.available)
        assertTrue(nullBinding.reason.orEmpty().contains("null binding"))
        assertEquals(2, unbindCount)
    }

    @Test
    fun `binding died before connecting retries once and then succeeds`() = runTest {
        var bindCount = 0
        var unbindCount = 0
        val result = session(
            bind = { connection, _ ->
                bindCount++
                if (bindCount == 1) {
                    connection.onBindingDied(null)
                } else {
                    connection.onServiceConnected(null, FakeBinder())
                }
                true
            },
            unbind = { unbindCount++ },
        ).collect()
        assertTrue(result.available)
        assertEquals(1099123, result.uid)
        assertEquals(2, bindCount)
        assertEquals(2, unbindCount)
    }

    @Test
    fun `both attempts dying before connect report the stopped-service failure`() = runTest {
        var bindCount = 0
        val result = session(
            bind = { connection, _ ->
                bindCount++
                connection.onBindingDied(null)
                true
            },
            unbind = {},
        ).collect()
        assertFalse(result.available)
        assertTrue(result.reason.orEmpty().contains("on both attempts"))
        assertEquals(2, bindCount)
    }

    @Test
    fun `binding died after connect reports a failure`() = runTest {
        val pending = mutableListOf<Runnable>()
        val result = session(
            bind = { connection, _ ->
                connection.onServiceConnected(null, FakeBinder())
                connection.onBindingDied(null)
                true
            },
            unbind = {},
            probeExecutor = Executor { pending.add(it) },
            bindAttempts = 1,
        ).collect()
        assertFalse(result.available)
        assertTrue(result.reason.orEmpty().contains("before it answered"))
    }

    @Test
    fun `binder call failure becomes a failure snapshot`() = runTest {
        val result = session(
            bind = { connection, _ ->
                connection.onServiceConnected(null, FakeBinder())
                true
            },
            unbind = {},
            call = { throw IllegalStateException("transaction was not handled") },
        ).collect()
        assertFalse(result.available)
        assertEquals("transaction was not handled", result.reason)
    }

    @Test
    fun `timed out binder call unbinds and blocks a second in-flight call until it returns`() = runTest {
        val pending = mutableListOf<Runnable>()
        val probeExecutor = Executor { pending.add(it) }
        val probeInFlight = AtomicBoolean(false)
        var unbindCount = 0
        val first = session(
            bind = { connection, _ ->
                connection.onServiceConnected(null, FakeBinder())
                true
            },
            unbind = { unbindCount++ },
            probeExecutor = probeExecutor,
            probeInFlight = probeInFlight,
        ).collect()
        assertFalse(first.available)
        assertTrue(first.reason.orEmpty().contains("timed out"))
        assertEquals(1, unbindCount)
        assertTrue(probeInFlight.get())

        val second = session(
            bind = { connection, _ ->
                connection.onServiceConnected(null, FakeBinder())
                true
            },
            unbind = { unbindCount++ },
            probeExecutor = probeExecutor,
            probeInFlight = probeInFlight,
        ).collect()
        assertFalse(second.available)
        assertTrue(second.reason.orEmpty().contains("still in flight"))
        assertEquals(2, unbindCount)

        pending.removeAt(0).run()
        assertFalse(probeInFlight.get())
        val third = session(
            bind = { connection, _ ->
                connection.onServiceConnected(null, FakeBinder())
                true
            },
            unbind = { unbindCount++ },
            probeInFlight = probeInFlight,
        ).collect()
        assertTrue(third.available)
    }

    @Test
    fun `cancelling collection unbinds the service`() = runTest {
        val pending = mutableListOf<Runnable>()
        val probeExecutor = Executor { pending.add(it) }
        var unbindCount = 0
        var result: SelinuxIsolatedProbeSnapshot? = null
        val job = launch {
            result = session(
                bind = { connection, _ ->
                    connection.onServiceConnected(null, FakeBinder())
                    true
                },
                unbind = { unbindCount++ },
                probeExecutor = probeExecutor,
            ).collect()
        }
        runCurrent()
        job.cancel()
        runCurrent()
        assertEquals(1, unbindCount)
        assertEquals(null, result)
    }
}
