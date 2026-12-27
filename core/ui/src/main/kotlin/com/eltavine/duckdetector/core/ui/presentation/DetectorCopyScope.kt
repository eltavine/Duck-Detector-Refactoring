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

package com.eltavine.duckdetector.core.ui.presentation

import androidx.compose.runtime.ProvidableCompositionLocal
import androidx.compose.runtime.staticCompositionLocalOf

/**
 * Chooses how the transitional detector UI treats text passed to a shared UI component.
 *
 * Cards that still pass canonical English to shared components stay in [Legacy]. A card that has
 * already rendered a value through the typed copy catalog wraps itself in [Resolved], so the
 * legacy exact-string lookup cannot translate that already-localized value a second time. The
 * already migrated card explicitly re-enables [Legacy] only around rows it has not migrated yet.
 */
public enum class DetectorCopyScope {
    Legacy,
    Resolved,
}

/**
 * Defaults to [DetectorCopyScope.Legacy] so unmigrated cards keep their current behavior. Only a
 * card that owns its resolved copy opts into the other scope.
 */
public val LocalDetectorCopyScope: ProvidableCompositionLocal<DetectorCopyScope> =
    staticCompositionLocalOf { DetectorCopyScope.Legacy }
