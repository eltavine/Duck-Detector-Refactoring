// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.dangerousapps.data.probes.hma

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.StrictMode
import com.eltavine.duckdetector.core.platform.BoundedBinderCall
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBehaviorCheck
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBehaviorDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPackageControlDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPackageControlBusyDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPackageControlDeadlineDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPlatformFailureDetail
import java.util.UUID
import kotlin.coroutines.cancellation.CancellationException

internal enum class PackageReply { MATCH, ABSENT, WRONG_NAME, DENIED, ERROR }

internal class VisibilityStackObservation {
    private var eligible = 0
    private var hints = 0
    private var hintedCalls = 0
    private var hintInCall = false

    fun beginQuery() { hintInCall = false }

    // The listener receives a Violation, not an authenticated remote stack. Retain counts only.
    fun observe(frames: List<String>) {
        val packageFrame = frames.any {
            it == "com.android.server.pm.ComputerEngine" ||
                it == "com.android.server.pm.PackageManagerService" ||
                it == "com.android.server.wm.ActivityStarter"
        }
        if (!packageFrame) return
        eligible++
        val marker = frames.any {
            it.endsWith(".HookBridge") || it.endsWith(".ezhooktool.xposed.HookChain") ||
                it == "ezhooktool.xposed.HookChain"
        }
        if (marker) {
            hints++
            if (!hintInCall) hintedCalls++
            hintInCall = true
        }
    }

    fun result(enabled: Boolean): HmaBehaviorCheck {
        val state = when {
            !enabled -> HmaCheckState.UNSUPPORTED
            eligible == 0 -> HmaCheckState.INCONCLUSIVE
            hintedCalls >= 2 -> HmaCheckState.INCONSISTENT
            hints > 0 -> HmaCheckState.INCONCLUSIVE
            else -> HmaCheckState.CONSISTENT
        }
        val explanation = describe(enabled)
        return HmaBehaviorCheck(
            HmaCheckKind.SERVICE_STACK,
            state,
            explanation.english(),
            explanation = explanation,
        )
    }

    private fun describe(enabled: Boolean): HmaPackageControlDetail = when {
        !enabled -> HmaPackageControlDetail.StrictModeNotApplicable
        eligible == 0 -> HmaPackageControlDetail.StrictModeNoEligible
        else -> HmaPackageControlDetail.StrictModeObserved(eligible, hints, hintedCalls)
    }
}

// The bounded worker owns its policy. A blocked Binder transaction cannot hold the scanner indefinitely.
internal class PackageControl(private val context: Context) {
    private val worker = BoundedBinderCall<List<HmaBehaviorCheck>>({ reason ->
        val explanation: HmaBehaviorDetail = when (reason) {
            BoundedBinderCall.BUSY_REASON -> HmaPackageControlBusyDetail
            BoundedBinderCall.DEADLINE_EXCEEDED_REASON -> HmaPackageControlDeadlineDetail
            else -> HmaPlatformFailureDetail(reason)
        }
        listOf(HmaCheckKind.ABSENT_PACKAGE_CONTROL, HmaCheckKind.SERVICE_STACK).map {
            HmaBehaviorCheck(it, HmaCheckState.UNAVAILABLE, explanation.english(), explanation = explanation)
        }
    })

    fun run(): List<HmaBehaviorCheck> = worker.run { expired -> runPackageControl(context, expired) }
}

private fun runPackageControl(context: Context, expired: () -> Boolean): List<HmaBehaviorCheck> {
    val pm = context.packageManager
    val absent = List(2) { "com.eltavine.probe.p" + UUID.randomUUID().toString().replace("-", "") }
    val stacks = VisibilityStackObservation()
    val enabled = Build.VERSION.SDK_INT in 33..37
    val previous = if (enabled) StrictMode.getThreadPolicy() else null
    val replies = try {
        // A worker without a Looper delivers the callback synchronously. Do not suspend inside this scope.
        if (previous != null) {
            StrictMode.setThreadPolicy(StrictMode.ThreadPolicy.Builder()
                .detectResourceMismatches().detectDiskWrites().detectCustomSlowCalls()
                .penaltyListener({ it.run() }) { v -> stacks.observe(v.stackTrace.map { it.className }) }
                .build())
        }
        (listOf(context.packageName) + absent + context.packageName).map {
            stacks.beginQuery()
            if (expired()) PackageReply.ERROR else lookup(pm, it)
        }
    } finally {
        if (previous != null) StrictMode.setThreadPolicy(previous)
    }
    return listOf(evaluatePackageReplies(replies), stacks.result(enabled))
}

@Suppress("DEPRECATION")
private fun lookup(pm: PackageManager, name: String): PackageReply = try {
    if (pm.getPackageInfo(name, 0).packageName == name) PackageReply.MATCH else PackageReply.WRONG_NAME
} catch (_: PackageManager.NameNotFoundException) {
    PackageReply.ABSENT
} catch (_: SecurityException) {
    PackageReply.DENIED
} catch (failure: RuntimeException) {
    if (failure is CancellationException) throw failure
    PackageReply.ERROR
}

internal fun evaluatePackageReplies(replies: List<PackageReply>): HmaBehaviorCheck {
    val state = when {
        replies.size != 4 -> HmaCheckState.INCONCLUSIVE
        PackageReply.DENIED in replies -> HmaCheckState.PERMISSION_LIMITED
        PackageReply.ERROR in replies -> HmaCheckState.UNAVAILABLE
        replies.first() != PackageReply.MATCH || replies.last() != PackageReply.MATCH -> HmaCheckState.INCONCLUSIVE
        replies[1] == PackageReply.ABSENT && replies[2] == PackageReply.ABSENT -> HmaCheckState.CONSISTENT
        replies[1] == replies[2] -> HmaCheckState.INCONSISTENT
        else -> HmaCheckState.INCONCLUSIVE
    }
    val explanation = HmaPackageControlDetail.PackageReplies(replies.map { it.name })
    return HmaBehaviorCheck(
        HmaCheckKind.ABSENT_PACKAGE_CONTROL,
        state,
        explanation.english(),
        explanation = explanation,
    )
}
