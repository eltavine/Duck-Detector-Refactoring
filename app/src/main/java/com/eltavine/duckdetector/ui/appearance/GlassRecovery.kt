/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.ui.appearance

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build
import android.system.OsConstants

internal data class UiExit(val process: String, val timestamp: Long, val foregroundSegfault: Boolean)

// Glasmio 0.1.6 uses RuntimeXfermode on API 36+. Some HWUI builds crash while
// rendering. Exit history cannot identify the renderer, so keep this fallback
// scoped to recent foreground native crashes on supported API levels.
internal fun shouldRecoverGlass(
    exits: List<UiExit>,
    mainProcess: String,
    selectedAt: Long,
    now: Long,
): Boolean {
    val latestMainExit = exits.firstOrNull { it.process == mainProcess } ?: return false
    return latestMainExit.foregroundSegfault &&
        latestMainExit.timestamp > selectedAt &&
        now - latestMainExit.timestamp in 0..DAY_MS
}

private const val DAY_MS = 24 * 60 * 60 * 1000L

internal fun Context.recentUiExits(): List<UiExit> {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return emptyList()
    return try {
        val manager = getSystemService(ActivityManager::class.java) ?: return emptyList()
        // Isolated workers share the package's bounded history. Filter before counting.
        manager.getHistoricalProcessExitReasons(packageName, 0, 0).map { exit ->
            UiExit(
                process = exit.processName,
                timestamp = exit.timestamp,
                foregroundSegfault = exit.reason == ApplicationExitInfo.REASON_CRASH_NATIVE &&
                    exit.status == OsConstants.SIGSEGV &&
                    exit.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND,
            )
        }
    } catch (_: RuntimeException) {
        // An unavailable system service must not prevent the first frame.
        emptyList()
    }
}
