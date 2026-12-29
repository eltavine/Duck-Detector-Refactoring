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

package com.eltavine.duckdetector.core.copy

/**
 * The typed, localized counterpart of a detector's headline.
 *
 * Detector-owned presentation copy implements this contract so consumers outside the owning
 * feature (dashboard findings, notifications) can render a detector's title, verdict and summary
 * through the shared [CopyResolver] without depending on the feature's UI or its copy catalog.
 * The canonical English strings on the report contract stay untouched for export and logging.
 * This presentation contract is not part of the stable SDK ABI.
 */
public interface DetectorHeadlineCopy {
    public val title: UiText

    public val verdict: UiText

    /**
     * The summary as paragraphs, rendered in order. Most cards have one paragraph; SELinux
     * publishes a variable number of them, so consumers must not assume a single [UiText].
     */
    public val summaryParagraphs: List<UiText>

    /** Shorter typed text for the dashboard's top findings; the card keeps its full summary. */
    public val findingDetail: UiText?
        get() = null
}
