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

package com.eltavine.duckdetector.features.sui.data.repository

import com.eltavine.duckdetector.core.platform.PlatformFailureName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import android.os.Process
import android.os.Bundle
import com.eltavine.duckdetector.core.platform.HiddenServiceManager
import com.eltavine.duckdetector.features.sui.domain.SuiFixedLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Emulator-only experimental probe of the legacy Shizuku callback.
 *
 * The same legacy protocol is exercised from an isolated service or the
 * ordinary App UID, to confirm that rejecting isolated UIDs does not break
 * Shizuku API compatibility for non-Hidden ordinary apps.
 * Only Binder identity is read; no privileged methods are invoked.
 *
 * The controlled harness MUST independently verify that Shizuku is absent,
 * and that Sui's legacy compatibility setting is the intended value.
 * If no hook handles this, a targeted broadcast to the absent Shizuku package
 * could be processed by ActivityManager (no existing receiver on the fixture).
 */
internal object OriginalLegacyRequestProbe {
    private const val REQUEST_BINDER = "rikka.shizuku.intent.action.REQUEST_BINDER"
    private const val SHIZUKU_PACKAGE = "moe.shizuku.privileged.api"
    private const val TRANSACTION_CALLBACK = IBinder.FIRST_CALL_TRANSACTION

    enum class Failure { NONE, UNSUPPORTED_LAYOUT, TARGET_INSTALLED, CALLER_IDENTITY, PACKAGE_GATE, SERVICE_GATE, REPLY_DENIED, REPLY_ERROR, TRANSACT_ERROR }

    data class Outcome(
        val uid: Int, val isolated: Boolean,
        val txCode: Int?, val transacted: Boolean?, val callback: Boolean,
        val remoteDescriptor: String?, val error: String?, val failure: Failure = Failure.NONE
    ) {
        val confirmed: Boolean
            get() = callback &&
                remoteDescriptor == "moe.shizuku.server.IShizukuService"
        fun report(): String =
            "uid=$uid isolated=$isolated " +
            "txCode=${txCode?.toString(16) ?: "-"} transacted=$transacted " +
            "callback=$callback confirmedSuiBinder=$confirmed " +
            "remoteDescriptor=${remoteDescriptor ?: "-"} " +
            "error=${error ?: "none"} failure=$failure"
    }

    fun describe(outcome: Outcome): SuiSignal {
        val label = fixedLabel(
            if (outcome.isolated) SuiFixedLabel.ISOLATED_LEGACY_RAW_BINDER
            else SuiFixedLabel.LEGACY_RAW_BINDER,
        )
        return typedSignal(
            label = label,
            detail = rawDetail(outcome.report()),
            state = when {
                outcome.confirmed -> SuiSignalState.DETECTED
                outcome.failure in setOf(Failure.UNSUPPORTED_LAYOUT, Failure.TARGET_INSTALLED) -> SuiSignalState.UNSUPPORTED
                outcome.transacted == true && outcome.failure in setOf(Failure.NONE, Failure.REPLY_DENIED) &&
                    !outcome.callback -> SuiSignalState.NOT_OBSERVED
                else -> SuiSignalState.UNAVAILABLE
            },
        )
    }

    fun collect(context: Context, requireIsolated: Boolean = true): Outcome {
        val uid = Process.myUid()
        val isolated = Process.isIsolated()
        if (isolated != requireIsolated ||
            (requireIsolated && uid % 100000 !in 99000..99999) ||
            (!requireIsolated && uid % 100000 in 99000..99999)) {
            return Outcome(uid, isolated, null, null, false, null,
                "unexpected caller process identity for requested experiment", Failure.CALLER_IDENTITY)
        }
        val codes = VerifiedLegacyBroadcastCarrier.supportedCodes()
            ?: return Outcome(uid, isolated, null, null, false, null,
                "unsupported AIDL transaction layout", Failure.UNSUPPORTED_LAYOUT)
        // This is NOT a Shizuku detector. The check only prevents the
        // experimental legacy request from reaching a real target package.
        try {
            context.packageManager.getPackageInfo(SHIZUKU_PACKAGE, 0)
            return Outcome(uid, isolated, null, null, false, null,
                "real Shizuku target package installed; refusing legacy request", Failure.TARGET_INSTALLED)
        } catch (_: PackageManager.NameNotFoundException) {
            // Absence checked again independently in the emulator harness.
        } catch (t: Throwable) {
            return Outcome(uid, isolated, null, null, false, null,
                "unable to verify Shizuku package absence: ${PlatformFailureName.of(t)}", Failure.PACKAGE_GATE)
        }
        val activity = try {
            HiddenServiceManager.getService("activity").getOrThrow()
        } catch (t: Throwable) {
            return Outcome(uid, isolated, null, null, false, null,
                "getService: ${PlatformFailureName.of(t)}", Failure.SERVICE_GATE)
        } ?: return Outcome(uid, isolated, null, null, false, null,
            "activity Binder missing", Failure.SERVICE_GATE)

        val response = AtomicReference<IBinder?>()
        val descriptor = AtomicReference<String?>()
        val latch = CountDownLatch(1)
        val callback = object : Binder() {
            override fun onTransact(
                code: Int, data: Parcel, reply: Parcel?, flags: Int
            ): Boolean {
                if (code != TRANSACTION_CALLBACK || Binder.getCallingUid() != 1000) return super.onTransact(code, data, reply, flags)
                try {
                    val service = data.readStrongBinder()
                    response.set(service)
                    descriptor.set(runCatching { service?.interfaceDescriptor }.getOrNull())
                } finally {
                    latch.countDown()
                }
                return true
            }
        }
        val extras = Bundle().apply { putBinder("binder", callback) }
        val intent = Intent(REQUEST_BINDER).apply {
            setPackage(SHIZUKU_PACKAGE)
            putExtra("data", extras)
        }
        val code = codes.broadcast // One source-verified AIDL transaction, not a sweep.
        val data = VerifiedLegacyBroadcastCarrier.prepare(code, codes, intent)
        val reply = Parcel.obtain()
        var handled: Boolean? = null
        var error: String? = null
        var failure = Failure.NONE
        try {
            handled = activity.transact(code, data, reply, 0)
            if (handled) {
                reply.setDataPosition(0)
                try { reply.readException() }
                catch (t: Throwable) {
                    error = "reply: ${PlatformFailureName.of(t)}"
                    failure = if (t is SecurityException) Failure.REPLY_DENIED else Failure.REPLY_ERROR
                }
            }
            latch.await(1200, TimeUnit.MILLISECONDS)
        } catch (t: Throwable) {
            error = "transact: ${PlatformFailureName.of(t)}: ${t.message?.take(110)}"
            failure = Failure.TRANSACT_ERROR
        } finally {
            data.recycle()
            reply.recycle()
        }
        return Outcome(uid, isolated, code, handled,
            response.get() != null, descriptor.get(), error, failure)
    }
}
