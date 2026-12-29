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

import com.eltavine.duckdetector.R
import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry

/** Binds scan-history failure copy keys to app-owned resources. */
internal val ScanHistoryCopyCatalog: AndroidCopyCatalog =
    AndroidCopyCatalog.from(ScanHistoryCopyKey.entries) { key ->
        when (key) {
            ScanHistoryCopyKey.SAVE_FAILED ->
                CopyEntry.Text(R.string.scan_history_copy_save_failed)
            ScanHistoryCopyKey.SAVE_FAILED_WITH_DETAIL ->
                CopyEntry.Text(R.string.scan_history_copy_save_failed_with_detail)
            ScanHistoryCopyKey.LOAD_FAILED ->
                CopyEntry.Text(R.string.scan_history_copy_load_failed)
            ScanHistoryCopyKey.LOAD_FAILED_WITH_DETAIL ->
                CopyEntry.Text(R.string.scan_history_copy_load_failed_with_detail)
            ScanHistoryCopyKey.CREATE_DIRECTORY_FAILED ->
                CopyEntry.Text(R.string.scan_history_copy_create_directory_failed)
            ScanHistoryCopyKey.CREATE_DIRECTORY_FAILED_WITH_DETAIL ->
                CopyEntry.Text(R.string.scan_history_copy_create_directory_failed_with_detail)
        }
    }
