// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.nativeroot.data.probes

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethod
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodCopy
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodOutcome
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodResult
import com.eltavine.duckdetector.features.nativeroot.domain.TextArg
import com.eltavine.duckdetector.features.nativeroot.domain.UiText

internal enum class SocketAttempt { OPENED, DENIED, UNSUPPORTED, SECURITY_EXCEPTION, ERROR, CLOSE_ERROR }

internal fun diagnosticSocketCheck(
    context: String,
    sdk: Int,
    attempt: () -> Pair<SocketAttempt, Int> = ::openAndRelease,
): NativeRootMethodResult {
    val type = context.trimEnd('\u0000', '\n')
    if (sdk !in 29..37) {
        return NativeRootMethodResult(NativeRootMethod.SOCK_DIAG, "Unsupported", NativeRootMethodOutcome.SUPPORT,
            "No policy baseline for API $sdk.",
            copy = NativeRootMethodCopy(
                summary = DomainCopyText.Message(NativeRootCopyId.SOCK_DIAG_SUMMARY_UNSUPPORTED),
                detail = DomainCopyText.Message(NativeRootCopyId.SOCK_DIAG_NO_BASELINE, DomainCopyArg.Literal(sdk.toString())),
            ))
    }
    if (!Regex("""u:r:untrusted_app(?:_25|_27|_29|_30|_32)?:s0(?::c[0-9]+(?:,c[0-9]+)*)?""").matches(type)) {
        return NativeRootMethodResult(NativeRootMethod.SOCK_DIAG, "Not evaluated", NativeRootMethodOutcome.SUPPORT,
            "An applicable ordinary untrusted_app domain could not be confirmed.",
            copy = NativeRootMethodCopy(
                summary = DomainCopyText.Message(NativeRootCopyId.SOCK_DIAG_NOT_EVALUATED),
                detail = DomainCopyText.Message(NativeRootCopyId.SOCK_DIAG_DOMAIN_UNCONFIRMED),
            ))
    }
    val (result, errno) = attempt()
    val (summary, outcome) = when (result) {
        SocketAttempt.DENIED -> "Creation denied" to NativeRootMethodOutcome.CLEAN
        SocketAttempt.OPENED -> "Creation allowed" to NativeRootMethodOutcome.WARNING
        SocketAttempt.CLOSE_ERROR -> "Allowed, close failed" to NativeRootMethodOutcome.WARNING
        SocketAttempt.UNSUPPORTED -> "Unsupported" to NativeRootMethodOutcome.SUPPORT
        SocketAttempt.SECURITY_EXCEPTION -> "Platform access restricted" to NativeRootMethodOutcome.SUPPORT
        SocketAttempt.ERROR -> "Unavailable" to NativeRootMethodOutcome.SUPPORT
    }
    val summaryCopy = DomainCopyText.Message(when (result) {
        SocketAttempt.DENIED -> NativeRootCopyId.SOCK_DIAG_SUMMARY_DENIED
        SocketAttempt.OPENED -> NativeRootCopyId.SOCK_DIAG_SUMMARY_ALLOWED
        SocketAttempt.CLOSE_ERROR -> NativeRootCopyId.SOCK_DIAG_SUMMARY_CLOSE_FAILED
        SocketAttempt.UNSUPPORTED -> NativeRootCopyId.SOCK_DIAG_SUMMARY_UNSUPPORTED
        SocketAttempt.SECURITY_EXCEPTION -> NativeRootCopyId.SOCK_DIAG_SUMMARY_RESTRICTED
        SocketAttempt.ERROR -> NativeRootCopyId.VALUE_UNAVAILABLE
    })
    val status = if (errno == 0) result.name else "$result errno=$errno"
    return NativeRootMethodResult(NativeRootMethod.SOCK_DIAG, summary, outcome,
        "NETLINK_SOCK_DIAG creation only. API $sdk, ${type.substringBefore(":s0")}, $status. No connection data requested. " +
            "Denial does not identify the enforcing layer. Success does not prove access to socket records.",
        copy = NativeRootMethodCopy(
            summary = summaryCopy,
            detail = DomainCopyText.Message(
                NativeRootCopyId.SOCK_DIAG_DETAIL,
                DomainCopyArg.Literal(sdk.toString()),
                DomainCopyArg.Literal(type.substringBefore(":s0")),
                DomainCopyArg.Literal(status),
            ),
        ))
}

private fun openAndRelease(): Pair<SocketAttempt, Int> {
    val socket = try {
        Os.socket(OsConstants.AF_NETLINK, OsConstants.SOCK_DGRAM or OsConstants.SOCK_CLOEXEC,
            OsConstants.NETLINK_INET_DIAG)
    } catch (e: ErrnoException) {
        val result = when (e.errno) {
            OsConstants.EACCES, OsConstants.EPERM -> SocketAttempt.DENIED
            OsConstants.EAFNOSUPPORT, OsConstants.EPROTONOSUPPORT -> SocketAttempt.UNSUPPORTED
            else -> SocketAttempt.ERROR
        }
        return result to e.errno
    } catch (_: SecurityException) {
        return SocketAttempt.SECURITY_EXCEPTION to 0
    }
    return try {
        Os.close(socket)
        SocketAttempt.OPENED to 0
    } catch (e: ErrnoException) {
        SocketAttempt.CLOSE_ERROR to e.errno
    } catch (_: SecurityException) {
        SocketAttempt.CLOSE_ERROR to 0
    }
}
