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

package com.eltavine.duckdetector.features.customrom.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText

/**
 * Copy for a clean property-area scan, including how many tracked names and property-area contexts
 * were actually checked. The original English producer enumerates four combinations; each has its
 * own message so translations never have to patch fragments together.
 */
internal fun cleanModificationDetailCopy(
    checkedModificationPropertyCount: Int,
    propertyAreaContextCount: Int,
): UiText = when {
    checkedModificationPropertyCount > 0 && propertyAreaContextCount > 0 -> message(
        CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION_COUNT_CONTEXTS,
        count(checkedModificationPropertyCount),
        count(propertyAreaContextCount),
    )
    checkedModificationPropertyCount > 0 -> message(
        CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION_COUNT,
        count(checkedModificationPropertyCount),
    )
    propertyAreaContextCount > 0 -> message(
        CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION_NAMES_CONTEXTS,
        count(propertyAreaContextCount),
    )
    else -> message(CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION)
}
