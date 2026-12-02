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
package com.eltavine.duckdetector.capability.bindertiming.data

import android.os.Handler
import android.os.Looper
import android.view.Choreographer
import androidx.annotation.Keep
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import com.eltavine.duckdetector.core.native.DuckDetectorNativeLibrary
import com.eltavine.duckdetector.core.platform.BoundedBinderCall
import com.eltavine.duckdetector.core.platform.PlatformFailureName
import com.eltavine.duckdetector.core.platform.TimingWorkerGate

/** Detector-owned, fresh NativeTest JNI samples; only this implementation is shared. */
public class NativeTestBinderTimingSampler(targets: Set<LegacyBinderTarget>) {
    private val selected = targets.toSet().also { require(it.isNotEmpty()) }
    private val profile = NativeTestBinderTimingProtocol
    private val order = profile.orderFor(selected)
    private val worker = BoundedBinderCall<BinderTimingSnapshot>(
        unavailable = BinderTimingSnapshot::unavailable,
        timeoutMillis = TIMEOUT_MS,
    )

    public fun run(): BinderTimingSnapshot {
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TIMEOUT_MS)
        return worker.run { expired ->
            TimingWorkerGate.Default.run(
                onBusy = { BinderTimingSnapshot.unavailable("Previous timing worker is still running") },
            ) timing@{
                if (expired()) return@timing BinderTimingSnapshot.unavailable("Timing deadline exceeded")
                collectSamples(expired, deadlineNanos)
            }
        }
    }

    private fun collectSamples(expired: () -> Boolean, deadlineNanos: Long): BinderTimingSnapshot {
        if (!DuckDetectorNativeLibrary.isLoaded) return BinderTimingSnapshot.unavailable(
            DuckDetectorNativeLibrary.loadFailureDetail,
        )
        val samples = try {
            nativeCollect(
                order.map { it.transaction }.toIntArray(),
                order.map { it.token }.toTypedArray(),
                FrameGate(expired),
                deadlineNanos,
            )
        } catch (failure: LinkageError) {
            return BinderTimingSnapshot.unavailable(PlatformFailureName.of(failure))
        } ?: return BinderTimingSnapshot.unavailable("Original JNI transaction setup unavailable")
        return profile.snapshotFor(selected, samples)
    }

    // NativeTest performs one complete round per render-loop invocation.
    // The dashboard is not a NativeActivity; wait for actual frame events
    // rather than a fixed sleep, without executing Binder calls on the UI thread.
    @Keep
    private class FrameGate(private val expired: () -> Boolean) {
        @Keep
        fun allowBatch(): Boolean = !expired()

        @Keep
        fun nextFrame(): Boolean {
            if (expired()) return false
            val handler = Handler(Looper.getMainLooper())
            val latch = CountDownLatch(1)
            val callback = Choreographer.FrameCallback { latch.countDown() }
            if (!handler.post {
                    if (!expired()) Choreographer.getInstance().postFrameCallback(callback)
                }
            ) return false
            try {
                while (!expired()) {
                    if (latch.await(50, TimeUnit.MILLISECONDS)) return !expired()
                }
                return false
            } finally {
                handler.post { Choreographer.getInstance().removeFrameCallback(callback) }
            }
        }
    }

    private external fun nativeCollect(
        transactions: IntArray,
        tokens: Array<String>,
        gate: FrameGate,
        deadlineNanos: Long,
    ): LongArray?

    private companion object {
        const val TIMEOUT_MS = 5_000L
    }
}
