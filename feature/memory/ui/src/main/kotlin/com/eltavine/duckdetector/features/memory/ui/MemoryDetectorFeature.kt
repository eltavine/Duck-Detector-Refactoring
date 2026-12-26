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

package com.eltavine.duckdetector.features.memory.ui

import com.eltavine.duckdetector.core.ui.detector.CardDetectorFeature
import com.eltavine.duckdetector.core.ui.detector.DetectorFeature
import com.eltavine.duckdetector.features.memory.detector.MemoryDetector
import com.eltavine.duckdetector.features.memory.ui.card.MemoryDetectorCard

/** The Memory card on the dashboard and its app-level Hook alert. */
val detectorFeature: DetectorFeature = CardDetectorFeature(
    detector = MemoryDetector,
    dialogs = { alert, onDismiss ->
        MemoryHookDetectedDialog(alert = alert, onDismiss = onDismiss)
    },
) { model ->
    MemoryDetectorCard(model = model)
}
