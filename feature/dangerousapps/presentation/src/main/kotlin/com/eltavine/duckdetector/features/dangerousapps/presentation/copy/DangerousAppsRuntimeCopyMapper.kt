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

package com.eltavine.duckdetector.features.dangerousapps.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsIssue
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCallOutcome
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcDetailKind

/** Localizes fixed scan-issue prose while keeping embedded raw diagnostics as literal arguments. */
internal fun DangerousAppsIssue.copyText(): UiText = when (this) {
    DangerousAppsIssue.ScanFailed -> message(DangerousAppsCopyKey.ISSUE_SCAN_FAILED)
    DangerousAppsIssue.VisibilityRestricted ->
        message(DangerousAppsCopyKey.ISSUE_VISIBILITY_RESTRICTED)
    is DangerousAppsIssue.LowVisibleInventory -> message(
        DangerousAppsCopyKey.ISSUE_LOW_VISIBLE_INVENTORY,
        rawArg(visibleCount.toString()),
    )
    DangerousAppsIssue.SharedStorageDenied ->
        message(DangerousAppsCopyKey.ISSUE_SHARED_STORAGE_DENIED)
    DangerousAppsIssue.NativeStatUnavailable ->
        message(DangerousAppsCopyKey.ISSUE_NATIVE_STAT_UNAVAILABLE)
    DangerousAppsIssue.InventorySelfAbsent ->
        message(DangerousAppsCopyKey.ISSUE_INVENTORY_SELF_ABSENT)
    is DangerousAppsIssue.PackageManagerUnavailable ->
        message(DangerousAppsCopyKey.ISSUE_PACKAGE_MANAGER_UNAVAILABLE, rawArg(detail))
}

/** Localizes fixed Thanox probe outcomes; the raw report detail remains available separately. */
internal fun ThanoxIpcDetailKind.copyText(): UiText = message(
    when (this) {
        ThanoxIpcDetailKind.SERVICE_UNAVAILABLE ->
            DangerousAppsCopyKey.THANOX_DETAIL_SERVICE_UNAVAILABLE
        ThanoxIpcDetailKind.SERVICE_QUERY_FAILED ->
            DangerousAppsCopyKey.THANOX_DETAIL_SERVICE_QUERY_FAILED
        ThanoxIpcDetailKind.TRANSACTION_NOT_HANDLED ->
            DangerousAppsCopyKey.THANOX_DETAIL_TRANSACTION_NOT_HANDLED
        ThanoxIpcDetailKind.EMPTY_REPLY -> DangerousAppsCopyKey.THANOX_DETAIL_EMPTY_REPLY
        ThanoxIpcDetailKind.NO_SERVER_BINDER ->
            DangerousAppsCopyKey.THANOX_DETAIL_NO_SERVER_BINDER
        ThanoxIpcDetailKind.INTERFACE_MISMATCH ->
            DangerousAppsCopyKey.THANOX_DETAIL_INTERFACE_MISMATCH
        ThanoxIpcDetailKind.IPC_DENIED -> DangerousAppsCopyKey.THANOX_DETAIL_IPC_DENIED
        ThanoxIpcDetailKind.IPC_UNAVAILABLE ->
            DangerousAppsCopyKey.THANOX_DETAIL_IPC_UNAVAILABLE
        ThanoxIpcDetailKind.MALFORMED_REPLY ->
            DangerousAppsCopyKey.THANOX_DETAIL_MALFORMED_REPLY
    },
)

internal fun localizedBoolean(value: Boolean): UiText = message(
    if (value) DangerousAppsCopyKey.HMA_BOOLEAN_TRUE else DangerousAppsCopyKey.HMA_BOOLEAN_FALSE,
)

internal fun localizedCallOutcome(outcome: HmaCallOutcome): UiText = message(
    when (outcome) {
        HmaCallOutcome.SECURITY_EXCEPTION -> DangerousAppsCopyKey.HMA_CALL_OUTCOME_SECURITY_EXCEPTION
        HmaCallOutcome.RETURNED -> DangerousAppsCopyKey.HMA_CALL_OUTCOME_RETURNED
        HmaCallOutcome.NAME_NOT_FOUND -> DangerousAppsCopyKey.HMA_CALL_OUTCOME_NAME_NOT_FOUND
        HmaCallOutcome.FAILED -> DangerousAppsCopyKey.HMA_CALL_OUTCOME_FAILED
        HmaCallOutcome.UNAVAILABLE -> DangerousAppsCopyKey.HMA_CALL_OUTCOME_UNAVAILABLE
    },
)

/** Technical names (package names, control labels) stay literal; only the list glue is localized. */
internal fun joinLocalizedRaw(values: List<String>): UiText =
    values.takeIf { it.isNotEmpty() }?.map(::raw)?.let(::joinCopy)
        ?: message(DangerousAppsCopyKey.HMA_VALUE_NONE)

internal fun joinLocalizedUids(values: List<Int>): UiText =
    joinLocalizedRaw(values.map(Int::toString))
