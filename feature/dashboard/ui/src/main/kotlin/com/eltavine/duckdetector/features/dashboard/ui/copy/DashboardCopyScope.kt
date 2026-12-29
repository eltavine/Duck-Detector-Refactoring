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
import com.eltavine.duckdetector.core.copy.CopyResolver
import com.eltavine.duckdetector.core.ui.copy.LocalCopyResolver

/**
 * Marks dashboard-owned copy while preserving the app-level typed copy resolver.
 *
 * The overview summary nests detector title descriptors into dashboard copy. The app composition
 * root merges both catalogs, so this boundary must not replace that resolver with a dashboard-only
 * one. Detector cards, the device profile card and DETECTOR-sourced findings stay outside it.
 */
@Composable
internal fun DashboardOwnedCopy(content: @Composable () -> Unit) {
    val resolver = rememberDashboardCopyResolver()
    CompositionLocalProvider(
        LocalCopyResolver provides resolver,
        content = content,
    )
}

/**
 * Resolves dashboard-owned descriptors outside composition, for example Toast feedback raised
 * from an export callback. Rendering code should use [DashboardOwnedCopy] and `UiText.resolve()`.
 */
@Composable
internal fun rememberDashboardCopyResolver(): CopyResolver {
    return LocalCopyResolver.current
}
