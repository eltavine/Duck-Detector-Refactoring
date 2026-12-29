// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.nativeroot.data.probes

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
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
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethod
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodCopy
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodOutcome
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodResult
import com.eltavine.duckdetector.features.nativeroot.domain.TextArg
import com.eltavine.duckdetector.features.nativeroot.domain.UiText
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeoutOrNull

private fun unavailable(reason: String, reasonCopy: UiText = DomainCopyText.Literal(reason)) = NativeRootMethodResult(
    NativeRootMethod.PAGE_PAIR, "Not evaluated", NativeRootMethodOutcome.SUPPORT, reason,
    copy = NativeRootMethodCopy(
        summary = DomainCopyText.Message(NativeRootCopyId.SOCK_DIAG_NOT_EVALUATED),
        detail = reasonCopy,
    ),
)

// A standalone positive can survive incomplete controls. A cross-process comparison cannot.
// Both arms must satisfy the existing four-attempt and kernel-scope contract for a negative.
private const val ATTEMPTS = 4

private fun NativeRootNativeSnapshot.comparable(): Boolean =
    available && kernelPatchSuperkeyAvailable && kernelPatchSuperkeyCheckedCount == ATTEMPTS &&
        kernelPatchSuperkeyHitCount in 0..ATTEMPTS && kernelPatchSuperkey == (kernelPatchSuperkeyHitCount > 0)

internal fun comparePageResidency(main: NativeRootNativeSnapshot, peer: IntArray?): NativeRootMethodResult {
    if (!main.comparable()) return unavailable(
        "Ordinary process lacks complete controls or supported ABI/kernel scope.",
        DomainCopyText.Message(NativeRootCopyId.PAGE_PAIR_REASON_NO_SCOPE),
    )
    val local = main.kernelPatchSuperkeyHitCount
    if (peer == null || peer.size != 4) return unavailable(
        "Isolated sample missing or malformed.",
        DomainCopyText.Message(NativeRootCopyId.PAGE_PAIR_REASON_MISSING_SAMPLE),
    )
    val (checked, hits, usable, denied) = peer
    if (denied == 1) return unavailable(
        "The isolated child was blocked by seccomp.",
        DomainCopyText.Message(NativeRootCopyId.PAGE_PAIR_REASON_SECCOMP),
    )
    if (denied != 0 || usable != 1 || checked != ATTEMPTS || hits !in 0..checked) {
        return unavailable(
            "Isolated sample outside scope or missing complete controls.",
            DomainCopyText.Message(NativeRootCopyId.PAGE_PAIR_REASON_OUT_OF_SCOPE),
        )
    }
    val differs = (local > 0) != (hits > 0)
    return NativeRootMethodResult(
        NativeRootMethod.PAGE_PAIR,
        if (differs) "Residency differs" else "Observations agree",
        if (differs) NativeRootMethodOutcome.WARNING else NativeRootMethodOutcome.CLEAN,
        "Resident pages in ordinary process $local/$ATTEMPTS, isolated process $hits/$checked. " +
            "Sequential samples run under different security policies. A difference cannot identify a hiding module.",
        copy = NativeRootMethodCopy(
            summary = DomainCopyText.Message(
                if (differs) NativeRootCopyId.PAGE_PAIR_SUMMARY_DIFFERS else NativeRootCopyId.PAGE_PAIR_SUMMARY_AGREE,
            ),
            detail = DomainCopyText.Message(
                NativeRootCopyId.PAGE_PAIR_DETAIL,
                DomainCopyArg.Literal(local.toString()),
                DomainCopyArg.Literal(ATTEMPTS.toString()),
                DomainCopyArg.Literal(hits.toString()),
                DomainCopyArg.Literal(checked.toString()),
            ),
        ),
    )
}

internal suspend fun observePagePair(context: Context?, main: NativeRootNativeSnapshot): NativeRootMethodResult {
    currentCoroutineContext().ensureActive()
    if (context == null || Process.isIsolated() || !Process.isApplicationUid(Process.myUid())) {
        return unavailable("Ordinary app context required.", DomainCopyText.Message(NativeRootCopyId.PAGE_PAIR_REASON_APP_CONTEXT))
    }
    if (!main.comparable()) return comparePageResidency(main, null)
    val result = CompletableDeferred<NativeRootMethodResult>()
    fun fail(reason: String, reasonCopy: UiText = DomainCopyText.Literal(reason)) { result.complete(unavailable(reason, reasonCopy)) }
    val reply = Messenger(Handler(Looper.getMainLooper()) { message ->
        if (!result.isActive) return@Handler true
        val uid = message.sendingUid
        val isolated = uid >= 0 && uid != Process.myUid() && uid / 100000 == Process.myUid() / 100000 &&
            if (Build.VERSION.SDK_INT >= 35) Process.isIsolatedUid(uid) else uid % 100000 in 99000..99999
        if (message.what != PageResidencyService.COLLECT || !isolated) {
            fail("Unexpected response or sender.", DomainCopyText.Message(NativeRootCopyId.PAGE_PAIR_REASON_UNEXPECTED_REPLY))
        } else {
            try {
                result.complete(comparePageResidency(main, message.data.getIntArray(PageResidencyService.RESULT)))
            } catch (_: RuntimeException) {
                fail("Invalid isolated reply.", DomainCopyText.Message(NativeRootCopyId.PAGE_PAIR_REASON_INVALID_REPLY))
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
        override fun onServiceDisconnected(name: ComponentName) =
            fail("Isolated service disconnected.", DomainCopyText.Message(NativeRootCopyId.PAGE_PAIR_REASON_DISCONNECTED))
        override fun onNullBinding(name: ComponentName) =
            fail("Service could not confirm isolation.", DomainCopyText.Message(NativeRootCopyId.PAGE_PAIR_REASON_NO_ISOLATION))
        override fun onBindingDied(name: ComponentName) =
            fail("Isolated binding died.", DomainCopyText.Message(NativeRootCopyId.PAGE_PAIR_REASON_BINDING_DIED))
    }
    return try {
        val intent = Intent(context, PageResidencyService::class.java)
        if (!context.bindService(intent, connection, Context.BIND_AUTO_CREATE)) {
            unavailable("Isolated service binding refused.", DomainCopyText.Message(NativeRootCopyId.PAGE_PAIR_REASON_BIND_REFUSED))
        } else {
            withTimeoutOrNull(3500L) { result.await() }
                ?: unavailable("Isolated sample timed out.", DomainCopyText.Message(NativeRootCopyId.PAGE_PAIR_REASON_TIMEOUT))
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
