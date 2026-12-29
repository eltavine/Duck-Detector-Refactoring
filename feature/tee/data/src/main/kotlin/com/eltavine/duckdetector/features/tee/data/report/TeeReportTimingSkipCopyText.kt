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

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey

internal fun timingSideChannelSkipSummaryCopy(skip: TimingSideChannelSkipSignature): TeeText =
    copyMessage(
        when (skip) {
            TimingSideChannelSkipSignature.TRICKY_STORE_PATCH_MODE,
            TimingSideChannelSkipSignature.TEE_SIMULATOR_PATCH_MODE,
            -> TeeIndicatorCopyKey.IND_TIMING_SKIP_KNOWN_MODULE_BODY
            TimingSideChannelSkipSignature.PRIVATE_BINDER_EXCEPTION ->
                TeeIndicatorCopyKey.IND_TIMING_SKIP_PRIVATE_BINDER_BODY
        },
    )

internal fun timingSideChannelSkipRowCopy(skip: TimingSideChannelSkipSignature): TeeText =
    copyMessage(
        when (skip) {
            TimingSideChannelSkipSignature.TRICKY_STORE_PATCH_MODE,
            TimingSideChannelSkipSignature.TEE_SIMULATOR_PATCH_MODE,
            -> TeeValueCopyKey.VAL_TIMING_SKIP_KNOWN_MODULE_ROW
            TimingSideChannelSkipSignature.PRIVATE_BINDER_EXCEPTION ->
                TeeValueCopyKey.VAL_TIMING_SKIP_PRIVATE_BINDER_ROW
        },
    )
