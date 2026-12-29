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

package com.eltavine.duckdetector.ui.scan.history.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.ui.scan.history.ScanHistoryFailure
import com.eltavine.duckdetector.ui.scan.history.ScanHistoryFailureKind

/** Maps a typed storage failure to a localized sentence, embedding raw diagnostics untouched. */
internal object ScanHistoryFailureCopyMapper {
    fun failureCopy(failure: ScanHistoryFailure): UiText.Message {
        val (withoutDetail, withDetail) = when (failure.kind) {
            ScanHistoryFailureKind.SAVE ->
                ScanHistoryCopyKey.SAVE_FAILED to ScanHistoryCopyKey.SAVE_FAILED_WITH_DETAIL
            ScanHistoryFailureKind.LOAD ->
                ScanHistoryCopyKey.LOAD_FAILED to ScanHistoryCopyKey.LOAD_FAILED_WITH_DETAIL
            ScanHistoryFailureKind.CREATE_DIRECTORY ->
                ScanHistoryCopyKey.CREATE_DIRECTORY_FAILED to
                    ScanHistoryCopyKey.CREATE_DIRECTORY_FAILED_WITH_DETAIL
        }
        val detail = failure.rawDetail
        return if (detail == null) {
            UiText.Message(withoutDetail)
        } else {
            UiText.Message(withDetail, listOf(TextArg.Literal(detail)))
        }
    }
}
