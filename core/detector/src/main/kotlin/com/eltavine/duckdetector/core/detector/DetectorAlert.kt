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

package com.eltavine.duckdetector.core.detector

/**
 * An app-level alert a detector derives from its completed domain report.
 *
 * Alerts are intentionally separate from [DetectorHeadline] card models. A card model is a
 * presentation projection, while an alert records evidence the detector decided the user must
 * see even if that projection is replaced before it reaches the dashboard. The UI chooses the
 * alert's wording; the detector owns which findings arm it and what evidence it carries.
 *
 * @property count the number of findings that armed the alert
 * @property items the findings to show, in the same order as the report
 */
public data class DetectorAlert(
    public val count: Int,
    public val items: List<DetectorAlertItem>,
)

/** One detector finding carried by a [DetectorAlert]. */
public data class DetectorAlertItem(
    public val label: String,
    public val detail: String? = null,
    public val detailMonospace: Boolean = false,
)
