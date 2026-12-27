// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.nativeroot.data.probes

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Process
import com.eltavine.duckdetector.core.platform.PlatformFailureName
import com.eltavine.duckdetector.features.nativeroot.data.native.NativeRootNativeSnapshot
import com.eltavine.duckdetector.features.nativeroot.data.service.PageResidencyService
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethod
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodOutcome
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeoutOrNull

private fun unavailable(reason: String) = NativeRootMethodResult(
    NativeRootMethod.PAGE_PAIR, "Not evaluated", NativeRootMethodOutcome.SUPPORT, reason,
)

// A standalone positive can survive incomplete controls. A cross-process comparison cannot.
// Both arms must satisfy the existing four-attempt and kernel-scope contract for a negative.
private const val ATTEMPTS = 4

private fun NativeRootNativeSnapshot.comparable(): Boolean =
    available && kernelPatchSuperkeyAvailable && kernelPatchSuperkeyCheckedCount == ATTEMPTS &&
        kernelPatchSuperkeyHitCount in 0..ATTEMPTS && kernelPatchSuperkey == (kernelPatchSuperkeyHitCount > 0)

internal fun comparePageResidency(main: NativeRootNativeSnapshot, peer: IntArray?): NativeRootMethodResult {
    if (!main.comparable()) return unavailable("Ordinary process lacks complete controls or supported ABI/kernel scope.")
    val local = main.kernelPatchSuperkeyHitCount
    if (peer == null || peer.size != 4) return unavailable("Isolated sample missing or malformed.")
    val (checked, hits, usable, denied) = peer
    if (denied == 1) return unavailable("The isolated child was blocked by seccomp.")
    if (denied != 0 || usable != 1 || checked != ATTEMPTS || hits !in 0..checked) {
        return unavailable("Isolated sample outside scope or missing complete controls.")
    }
    val differs = (local > 0) != (hits > 0)
    return NativeRootMethodResult(
        NativeRootMethod.PAGE_PAIR,
        if (differs) "Residency differs" else "Observations agree",
        if (differs) NativeRootMethodOutcome.WARNING else NativeRootMethodOutcome.CLEAN,
        "Resident pages in ordinary process $local/$ATTEMPTS, isolated process $hits/$checked. " +
            "Sequential samples run under different security policies. A difference cannot identify a hiding module.",
    )
}

internal suspend fun observePagePair(context: Context?, main: NativeRootNativeSnapshot): NativeRootMethodResult {
    currentCoroutineContext().ensureActive()
    if (context == null || Process.isIsolated() || !Process.isApplicationUid(Process.myUid())) return unavailable("Ordinary app context required.")
    if (!main.comparable()) return comparePageResidency(main, null)
    val result = CompletableDeferred<NativeRootMethodResult>()
    fun fail(reason: String) { result.complete(unavailable(reason)) }
    val reply = Messenger(Handler(Looper.getMainLooper()) { message ->
        if (!result.isActive) return@Handler true
        val uid = message.sendingUid
        val isolated = uid >= 0 && uid != Process.myUid() && uid / 100000 == Process.myUid() / 100000 &&
            if (Build.VERSION.SDK_INT >= 35) Process.isIsolatedUid(uid) else uid % 100000 in 99000..99999
        if (message.what != PageResidencyService.COLLECT || !isolated) {
            fail("Unexpected response or sender.")
        } else {
            try {
                result.complete(comparePageResidency(main, message.data.getIntArray(PageResidencyService.RESULT)))
            } catch (_: RuntimeException) {
                fail("Invalid isolated reply.")
            }
        }
        true
    })
    val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, service: IBinder) {
            if (!result.isActive) return
            try {
                Messenger(service).send(Message.obtain(null, PageResidencyService.COLLECT).apply { replyTo = reply })
            } catch (failure: Exception) {
                fail(PlatformFailureName.describe(failure))
            }
        }
        override fun onServiceDisconnected(name: ComponentName) = fail("Isolated service disconnected.")
        override fun onNullBinding(name: ComponentName) = fail("Service could not confirm isolation.")
        override fun onBindingDied(name: ComponentName) = fail("Isolated binding died.")
    }
    return try {
        val intent = Intent(context, PageResidencyService::class.java)
        if (!context.bindService(intent, connection, Context.BIND_AUTO_CREATE)) {
            unavailable("Isolated service binding refused.")
        } else {
            withTimeoutOrNull(3500L) { result.await() } ?: unavailable("Isolated sample timed out.")
        }
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (failure: Exception) {
        unavailable(PlatformFailureName.describe(failure))
    } finally {
        result.cancel()
        // ContextImpl may register the dispatcher even if bindService returns false.
        try {
            context.unbindService(connection)
        } catch (_: IllegalArgumentException) {
            // No registration survived the failed bind.
        } catch (_: SecurityException) {
            // Do not mask an in-flight cancellation with a framework cleanup exception.
        }
    }
}
