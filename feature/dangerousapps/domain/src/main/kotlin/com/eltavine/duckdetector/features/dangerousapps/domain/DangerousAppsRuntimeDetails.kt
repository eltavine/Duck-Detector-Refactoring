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

package com.eltavine.duckdetector.features.dangerousapps.domain

/** Scan issue with fixed prose; raw exception messages stay outside this hierarchy. */
sealed interface DangerousAppsIssue {
    fun english(): String

    data object ScanFailed : DangerousAppsIssue {
        override fun english(): String = "Dangerous app scan failed."
    }

    data object VisibilityRestricted : DangerousAppsIssue {
        override fun english(): String = "PackageManager visibility is restricted on this device profile."
    }

    data class LowVisibleInventory(val visibleCount: Int) : DangerousAppsIssue {
        override fun english(): String =
            "PackageManager returned only $visibleCount visible packages despite a full inventory result. " +
                "This can happen under HMA-style whitelist filtering."
    }

    data object SharedStorageDenied : DangerousAppsIssue {
        override fun english(): String =
            "Shared external-storage baseline paths all returned EACCES/EPERM. " +
                "This suggests shared user gid or related zygote storage groups may have been restricted."
    }

    data object NativeStatUnavailable : DangerousAppsIssue {
        override fun english(): String =
            "The native /data/data stat could not run, so apps it alone would find may be missing."
    }

    data object InventorySelfAbsent : DangerousAppsIssue {
        override fun english(): String =
            "PackageManager inventory did not include this app, so package absence is inconclusive."
    }

    data class PackageManagerUnavailable(val detail: String) : DangerousAppsIssue {
        override fun english(): String = "PackageManager inventory unavailable: $detail"
    }
}

/** Fixed explanations emitted by [ThanoxIpcProbe]. */
enum class ThanoxIpcDetailKind {
    SERVICE_UNAVAILABLE,
    SERVICE_QUERY_FAILED,
    TRANSACTION_NOT_HANDLED,
    EMPTY_REPLY,
    NO_SERVER_BINDER,
    INTERFACE_MISMATCH,
    IPC_DENIED,
    IPC_UNAVAILABLE,
    MALFORMED_REPLY,
    ;

    fun english(): String = when (this) {
        SERVICE_UNAVAILABLE -> "The system dropbox service was unavailable."
        SERVICE_QUERY_FAILED -> "The system dropbox service could not be queried."
        TRANSACTION_NOT_HANDLED -> "The Thanox transaction was not handled."
        EMPTY_REPLY -> "The transaction returned an empty reply."
        NO_SERVER_BINDER -> "The reply contained no server Binder."
        INTERFACE_MISMATCH -> "The returned Binder did not expose the Thanox interface."
        IPC_DENIED -> "The IPC query was denied."
        IPC_UNAVAILABLE -> "The IPC transport or returned Binder was unavailable."
        MALFORMED_REPLY -> "The IPC reply was malformed or unrecognized."
    }
}

fun thanoxIpcReport(
    state: ThanoxIpcState,
    detailKind: ThanoxIpcDetailKind,
    observedDescriptor: String? = null,
): ThanoxIpcReport = ThanoxIpcReport(
    state = state,
    observedDescriptor = observedDescriptor,
    detail = detailKind.english(),
    detailKind = detailKind,
)
