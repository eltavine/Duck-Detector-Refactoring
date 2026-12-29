// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.nativeroot.data.probes

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Process
import com.eltavine.duckdetector.core.platform.PlatformFailureName
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethod
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodCopy
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodOutcome
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodResult
import com.eltavine.duckdetector.features.nativeroot.domain.TextArg
import com.eltavine.duckdetector.features.nativeroot.domain.UiText
import java.io.File
import java.io.IOException
import kotlin.coroutines.cancellation.CancellationException

internal fun readSelfCredentials(thread: LongArray?): NativeRootMethodResult {
    val status = try {
        File("/proc/self/status").readText()
    } catch (failure: IOException) {
        val reason = PlatformFailureName.of(failure)
        return evaluateCredentials("", Process.myUid(), thread, reason, DomainCopyText.Literal(reason))
    } catch (_: SecurityException) {
        return evaluateCredentials(
            "", Process.myUid(), thread, "Permission denied",
            DomainCopyText.Message(NativeRootCopyId.SELF_UIDS_STATUS_PERMISSION_DENIED),
        )
    }
    return evaluateCredentials(status, Process.myUid(), thread)
}

private fun leaderUids(status: String): List<Int>? {
    // ACK fs/proc/array.c projects four IDs from one cred reference into the reader's namespace.
    val fields = status.lineSequence().singleOrNull { it.startsWith("Uid:") }
        ?.substringAfter(':')?.trim()?.split(Regex("""\s+""")) ?: return null
    if (fields.size != 4) return null
    return fields.map { part ->
        if (part.any { it !in '0'..'9' }) return null
        part.toIntOrNull() ?: return null
    }
}

internal fun evaluateCredentials(
    status: String,
    caller: Int,
    thread: LongArray?,
    statusFailure: String = "Missing, duplicate or malformed Uid field",
    statusFailureCopy: UiText = DomainCopyText.Message(NativeRootCopyId.SELF_UIDS_STATUS_MALFORMED),
): NativeRootMethodResult {
    val leader = leaderUids(status)
    val current = thread?.takeIf { it.size == 4 && it[0] == 0L }?.drop(1)
        ?.takeIf { values -> values.all { it in 0..Int.MAX_VALUE.toLong() } }?.map(Long::toInt)
    // Do not let a denied procfs read suppress a separate positive from getresuid, or vice versa.
    val ids = leader.orEmpty().take(3) + current.orEmpty() + listOfNotNull(caller.takeIf { it >= 0 })
    val zero = 0 in ids
    val mismatch = ids.distinct().size > 1
    val incomplete = current == null || leader == null || caller < 0
    val summary = when {
        zero -> "UID 0 observed"
        mismatch -> "Different UIDs"
        incomplete -> "Incomplete credentials"
        else -> "Consistent"
    }
    val summaryCopy = DomainCopyText.Message(
        when {
            zero -> NativeRootCopyId.SELF_UIDS_SUMMARY_ZERO
            mismatch -> NativeRootCopyId.SELF_UIDS_SUMMARY_MISMATCH
            incomplete -> NativeRootCopyId.SELF_UIDS_SUMMARY_INCOMPLETE
            else -> NativeRootCopyId.SELF_UIDS_SUMMARY_CONSISTENT
        },
    )
    val outcome = when {
        zero || mismatch -> NativeRootMethodOutcome.WARNING
        incomplete -> NativeRootMethodOutcome.SUPPORT
        else -> NativeRootMethodOutcome.CLEAN
    }
    val leaderDetail = leader?.joinToString("/") ?: statusFailure
    val threadDetail = current?.joinToString("/") ?: when {
        thread == null -> "native bridge unavailable"
        thread.size == 4 && thread[0] > 0 -> "errno=${thread[0]}"
        else -> "invalid result"
    }
    val leaderDetailCopy = leader?.joinToString("/")?.let(UiText::Literal) ?: statusFailureCopy
    val threadDetailCopy = current?.joinToString("/")?.let(UiText::Literal) ?: when {
        thread == null -> DomainCopyText.Message(NativeRootCopyId.SELF_UIDS_THREAD_UNAVAILABLE)
        thread.size == 4 && thread[0] > 0 ->
            DomainCopyText.Message(NativeRootCopyId.SELF_UIDS_THREAD_ERRNO, DomainCopyArg.Literal(thread[0].toString()))
        else -> DomainCopyText.Message(NativeRootCopyId.SELF_UIDS_THREAD_INVALID)
    }
    return NativeRootMethodResult(
        NativeRootMethod.SELF_UIDS, summary, outcome,
        "Process leader real/effective/saved/fs=$leaderDetail. " +
            "Calling thread UID=$caller, getresuid=$threadDetail. " +
            "Namespace-relative, non-atomic observations cannot establish how credentials were acquired.",
        copy = NativeRootMethodCopy(
            summary = summaryCopy,
            detail = DomainCopyText.Message(
                NativeRootCopyId.SELF_UIDS_DETAIL,
                DomainCopyArg.Nested(leaderDetailCopy),
                DomainCopyArg.Literal(caller.toString()),
                DomainCopyArg.Nested(threadDetailCopy),
            ),
        ),
    )
}

internal data class PrivilegedPackage(
    val uid: Int,
    val system: Boolean,
    val source: String,
    val updated: Boolean = false,
)

@Suppress("DEPRECATION")
internal fun Context.lookupPackageIdentity(name: String): PrivilegedPackage? = try {
    val info = packageManager.getApplicationInfo(name, 0)
    if (info.packageName == name && info.uid > 0) {
        PrivilegedPackage(info.uid, info.flags and ApplicationInfo.FLAG_SYSTEM != 0, info.sourceDir.orEmpty(),
            info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0)
    } else null
} catch (_: PackageManager.NameNotFoundException) {
    null
} catch (failure: RuntimeException) {
    if (failure is CancellationException) throw failure
    null
}

private val privPath = Regex("""/(?:system|system_ext|product|vendor|odm|system/(?:product|system_ext|vendor))/priv-app/[^/]+/[^/]+\.apk""")
private val packagePattern = Regex("""[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+""")

internal fun auditPrivilegedNames(
    samples: List<RootProcessSample>,
    denied: Int,
    lookup: (String) -> PrivilegedPackage?,
): NativeRootMethodResult {
    val candidates = samples.asSequence().filter { it.uid == 0 && (it.statmPages ?: 0) > 0 }
        .map { it.cmdline.substringBefore(' ').substringBefore(':') }
        .filter(packagePattern::matches).distinct().toList()
    var unresolved = 0
    val conflicts = candidates.take(24).mapNotNull { name ->
        val app = lookup(name)
        when {
            app == null || app.uid <= 0 || app.updated || app.source.isBlank() -> { unresolved++; null }
            app.system && privPath.matches(app.source) &&
                app.source.split('/').none { it == "." || it == ".." } -> "$name (package UID ${app.uid})"
            else -> null
        }
    }
    val incomplete = samples.count {
        it.uid == null || it.statmPages == null || (it.uid == 0 && it.statmPages > 0 && it.cmdline.isBlank())
    }
    val limited = candidates.isEmpty() || unresolved > 0 || candidates.size > 24 || denied > 0 || incomplete > 0
    val summary = when {
        conflicts.isNotEmpty() -> "Name overlap"
        candidates.isEmpty() -> "No visible candidates"
        limited -> "Partial"
        else -> "No visible overlap"
    }
    val summaryCopy = DomainCopyText.Message(
        when {
            conflicts.isNotEmpty() -> NativeRootCopyId.PRIV_SUMMARY_NAME_OVERLAP
            candidates.isEmpty() -> NativeRootCopyId.PRIV_SUMMARY_NO_CANDIDATES
            limited -> NativeRootCopyId.PRIV_SUMMARY_PARTIAL
            else -> NativeRootCopyId.PRIV_SUMMARY_NO_OVERLAP
        },
    )
    val conflictText = conflicts.joinToString(postfix = if (conflicts.isEmpty()) "" else ". ")
    return NativeRootMethodResult(
        NativeRootMethod.PRIVILEGED_IDENTITY,
        summary,
        when {
            conflicts.isNotEmpty() -> NativeRootMethodOutcome.WARNING
            limited -> NativeRootMethodOutcome.SUPPORT
            else -> NativeRootMethodOutcome.CLEAN
        },
        "Visible UID 0 package names=${candidates.size}, queried=${minOf(24, candidates.size)}, " +
            "unresolved=$unresolved, inaccessible records=$denied, incomplete=$incomplete. " +
            conflictText +
            "Only original priv-app paths are compared. Updated system packages are unresolved. A name can be shared or reused. " +
            "An overlap does not prove ownership, privileged permissions or impersonation.",
        copy = NativeRootMethodCopy(
            summary = summaryCopy,
            detail = DomainCopyText.Message(
                NativeRootCopyId.PRIV_DETAIL,
                DomainCopyArg.Literal(candidates.size.toString()),
                DomainCopyArg.Literal(minOf(24, candidates.size).toString()),
                DomainCopyArg.Literal(unresolved.toString()),
                DomainCopyArg.Literal(denied.toString()),
                DomainCopyArg.Literal(incomplete.toString()),
                DomainCopyArg.Literal(conflictText),
            ),
        ),
    )
}
