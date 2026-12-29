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

import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppCategory
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsHeaderFact

/** Typed enum-to-key tables; no user-visible choice depends on comparing English labels. */
internal fun DangerousAppsHeaderFact.copyKey(): DangerousAppsCopyKey = when (this) {
    DangerousAppsHeaderFact.TARGETS -> DangerousAppsCopyKey.FACT_TARGETS
    DangerousAppsHeaderFact.RUNTIME -> DangerousAppsCopyKey.FACT_RUNTIME
    DangerousAppsHeaderFact.PM -> DangerousAppsCopyKey.FACT_PM
    DangerousAppsHeaderFact.HITS -> DangerousAppsCopyKey.FACT_HITS
    DangerousAppsHeaderFact.HIDDEN -> DangerousAppsCopyKey.FACT_HIDDEN
}

internal fun DangerousDetectionMethodKind.copyKey(): DangerousAppsCopyKey = when (this) {
    DangerousDetectionMethodKind.PACKAGE_MANAGER -> DangerousAppsCopyKey.METHOD_KIND_PACKAGE_MANAGER
    DangerousDetectionMethodKind.CREATE_PACKAGE_CONTEXT_ZIP ->
        DangerousAppsCopyKey.METHOD_KIND_CREATE_PACKAGE_CONTEXT_ZIP
    DangerousDetectionMethodKind.OPEN_APK_FD -> DangerousAppsCopyKey.METHOD_KIND_OPEN_APK_FD
    DangerousDetectionMethodKind.DIRECTORY_LISTING -> DangerousAppsCopyKey.METHOD_KIND_DIRECTORY_LISTING
    DangerousDetectionMethodKind.ZWC_BYPASS -> DangerousAppsCopyKey.METHOD_KIND_ZWC_BYPASS
    DangerousDetectionMethodKind.IGNORABLE_CODEPOINT_BYPASS ->
        DangerousAppsCopyKey.METHOD_KIND_IGNORABLE_CODEPOINT_BYPASS
    DangerousDetectionMethodKind.FUSE_STAT -> DangerousAppsCopyKey.METHOD_KIND_FUSE_STAT
    DangerousDetectionMethodKind.NATIVE_DATA_STAT -> DangerousAppsCopyKey.METHOD_KIND_NATIVE_DATA_STAT
    DangerousDetectionMethodKind.SPECIAL_PATH -> DangerousAppsCopyKey.METHOD_KIND_SPECIAL_PATH
    DangerousDetectionMethodKind.SCENE_LOOPBACK -> DangerousAppsCopyKey.METHOD_KIND_SCENE_LOOPBACK
    DangerousDetectionMethodKind.SCENE_DEBUGFS_CONTEXT -> DangerousAppsCopyKey.METHOD_KIND_SCENE_DEBUGFS_CONTEXT
    DangerousDetectionMethodKind.THANOX_IPC -> DangerousAppsCopyKey.METHOD_KIND_THANOX_IPC
    DangerousDetectionMethodKind.ACCESSIBILITY_SERVICE -> DangerousAppsCopyKey.METHOD_KIND_ACCESSIBILITY_SERVICE
    DangerousDetectionMethodKind.SCENE_BROADCAST -> DangerousAppsCopyKey.METHOD_KIND_SCENE_BROADCAST
    DangerousDetectionMethodKind.PACKAGE_INSTALLER_SESSION ->
        DangerousAppsCopyKey.METHOD_KIND_PACKAGE_INSTALLER_SESSION
}

internal fun HmaCheckKind.copyKey(): DangerousAppsCopyKey = when (this) {
    HmaCheckKind.BROADCAST_CROSS_USER -> DangerousAppsCopyKey.METHOD_KIND_BROADCAST_CROSS_USER
    HmaCheckKind.BROADCAST_RESULT_COMPLETION -> DangerousAppsCopyKey.METHOD_KIND_BROADCAST_RESULT_COMPLETION
    HmaCheckKind.BROADCAST_RESULT_TO -> DangerousAppsCopyKey.METHOD_KIND_BROADCAST_RESULT_TO
    HmaCheckKind.PACKAGE_INFO_EXCEPTION -> DangerousAppsCopyKey.METHOD_KIND_PACKAGE_INFO_EXCEPTION
    HmaCheckKind.APPLICATION_INFO_EXCEPTION -> DangerousAppsCopyKey.METHOD_KIND_APPLICATION_INFO_EXCEPTION
    HmaCheckKind.INPUT_METHOD_PACKAGE_VISIBILITY ->
        DangerousAppsCopyKey.METHOD_KIND_INPUT_METHOD_VISIBILITY
    HmaCheckKind.UID_TASK_VISIBILITY -> DangerousAppsCopyKey.METHOD_KIND_UID_TASK_VISIBILITY
    HmaCheckKind.SECCOMP_UID_FILTER -> DangerousAppsCopyKey.METHOD_KIND_SECCOMP_UID_FILTER
    HmaCheckKind.UID_PERMISSION_VISIBILITY -> DangerousAppsCopyKey.METHOD_KIND_UID_PERMISSION_VISIBILITY
    HmaCheckKind.ABSENT_PACKAGE_CONTROL -> DangerousAppsCopyKey.METHOD_KIND_ABSENT_PACKAGE_CONTROL
    HmaCheckKind.SERVICE_STACK -> DangerousAppsCopyKey.METHOD_KIND_SERVICE_STACK
}

internal fun HmaCheckState.copyKey(): DangerousAppsCopyKey = when (this) {
    HmaCheckState.CONSISTENT -> DangerousAppsCopyKey.HMA_STATE_CONSISTENT
    HmaCheckState.INCONSISTENT -> DangerousAppsCopyKey.HMA_STATE_INCONSISTENT
    HmaCheckState.TIMING_ANOMALY -> DangerousAppsCopyKey.HMA_STATE_TIMING_ANOMALY
    HmaCheckState.INCONCLUSIVE -> DangerousAppsCopyKey.HMA_STATE_INCONCLUSIVE
    HmaCheckState.UNAVAILABLE -> DangerousAppsCopyKey.HMA_STATE_UNAVAILABLE
    HmaCheckState.UNSUPPORTED -> DangerousAppsCopyKey.HMA_STATE_UNSUPPORTED
    HmaCheckState.PERMISSION_LIMITED -> DangerousAppsCopyKey.HMA_STATE_PERMISSION_LIMITED
    HmaCheckState.PARTIAL -> DangerousAppsCopyKey.HMA_STATE_PARTIAL
    HmaCheckState.EXPERIMENTAL_ANOMALY -> DangerousAppsCopyKey.HMA_STATE_EXPERIMENTAL_ANOMALY
}

internal fun DangerousAppCategory.copyKey(): DangerousAppsCopyKey = when (this) {
    DangerousAppCategory.HOOK_FRAMEWORK -> DangerousAppsCopyKey.CATEGORY_HOOK_FRAMEWORK
    DangerousAppCategory.APP_HIDE_TOOL -> DangerousAppsCopyKey.CATEGORY_APP_HIDE_TOOL
    DangerousAppCategory.ROOT_TOOL -> DangerousAppsCopyKey.CATEGORY_ROOT_TOOL
    DangerousAppCategory.LOCATION_SPOOF -> DangerousAppsCopyKey.CATEGORY_LOCATION_SPOOF
    DangerousAppCategory.MOD_TOOL -> DangerousAppsCopyKey.CATEGORY_MOD_TOOL
    DangerousAppCategory.CHAT_HOOK -> DangerousAppsCopyKey.CATEGORY_CHAT_HOOK
    DangerousAppCategory.SYSTEM_MODIFICATION -> DangerousAppsCopyKey.CATEGORY_SYSTEM_MODIFICATION
    DangerousAppCategory.DEVICE_ID_MODIFICATION -> DangerousAppsCopyKey.CATEGORY_DEVICE_ID_MODIFICATION
    DangerousAppCategory.PRIVACY_BYPASS -> DangerousAppsCopyKey.CATEGORY_PRIVACY_BYPASS
    DangerousAppCategory.BACKGROUND_CONTROL -> DangerousAppsCopyKey.CATEGORY_BACKGROUND_CONTROL
    DangerousAppCategory.TERMINAL_DEV -> DangerousAppsCopyKey.CATEGORY_TERMINAL_DEV
    DangerousAppCategory.MISC -> DangerousAppsCopyKey.CATEGORY_MISC
}
