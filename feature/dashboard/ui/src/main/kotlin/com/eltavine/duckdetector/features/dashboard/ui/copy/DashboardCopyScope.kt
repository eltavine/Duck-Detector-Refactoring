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

package com.eltavine.duckdetector.features.dashboard.ui.copy

import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import com.eltavine.duckdetector.core.copy.CopyResolver
import com.eltavine.duckdetector.core.ui.copy.AndroidCopyResolver
import com.eltavine.duckdetector.core.ui.copy.LocalCopyResolver
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope

/**
 * Provides the dashboard-owned typed copy resolver and marks the subtree as resolved.
 *
 * Keep this scope around dashboard-owned copy only. It must never wrap detector cards, the
 * device profile card or DETECTOR-sourced finding rows: those rely on the app-level resolver and
 * the legacy lookup, and a dashboard-only resolver cannot resolve their keys.
 */
@Composable
internal fun DashboardOwnedCopy(content: @Composable () -> Unit) {
    val resolver = rememberDashboardCopyResolver()
    CompositionLocalProvider(
        LocalCopyResolver provides resolver,
        LocalDetectorCopyScope provides DetectorCopyScope.Resolved,
        content = content,
    )
}

/**
 * Resolves dashboard-owned descriptors outside composition, for example Toast feedback raised
 * from an export callback. Rendering code should use [DashboardOwnedCopy] and `UiText.resolve()`.
 */
@Composable
internal fun rememberDashboardCopyResolver(): CopyResolver {
    val context = LocalContext.current
    return remember(context) { AndroidCopyResolver(context, DashboardCopyCatalog) }
}
