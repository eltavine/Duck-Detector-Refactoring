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

package com.eltavine.duckdetector.features.update.ui

import android.widget.Toast
import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.platform.LocalContext
import com.eltavine.duckdetector.features.update.domain.UpdateDownloadFailure
import com.eltavine.duckdetector.features.update.presentation.UpdateDownloadState
import com.eltavine.duckdetector.features.update.presentation.UpdateUiState

@Composable
fun UpdateDownloadFailureToast(state: UpdateUiState) {
    val failure = state.download as? UpdateDownloadState.Failed ?: return
    val context = LocalContext.current
    // The dialog already explains the failure. Dismissing it later must not replay the toast.
    LaunchedEffect(failure) {
        if (!state.isDialogVisible) {
            Toast.makeText(context, failure.reason.messageRes(), Toast.LENGTH_SHORT).show()
        }
    }
}

@StringRes
internal fun UpdateDownloadFailure.messageRes(): Int = when (this) {
    UpdateDownloadFailure.MANIFEST_UNAVAILABLE -> R.string.update_download_failed_manifest
    UpdateDownloadFailure.SIZE_MISMATCH -> R.string.update_download_failed_size
    UpdateDownloadFailure.DIGEST_MISMATCH -> R.string.update_download_failed_checksum
    UpdateDownloadFailure.NETWORK -> R.string.update_download_failed_network
    UpdateDownloadFailure.STORAGE -> R.string.update_download_failed_storage
    UpdateDownloadFailure.UNKNOWN -> R.string.update_download_failed
}
