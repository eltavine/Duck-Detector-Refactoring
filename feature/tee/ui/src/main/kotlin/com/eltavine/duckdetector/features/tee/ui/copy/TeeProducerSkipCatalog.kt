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

package com.eltavine.duckdetector.features.tee.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSkipDetailCopyKey
import com.eltavine.duckdetector.features.tee.ui.R

/** Typed explanations shown when expensive TEE probes are deliberately skipped. */
internal fun producerSkipCatalog(): AndroidCopyCatalog =
    producerBind(TeeSkipDetailCopyKey.entries) { key ->
        when (key) {
            TeeSkipDetailCopyKey.SKIP_IMPORT_KEY_NARRATIVE ->
                CopyEntry.Text(R.string.tee_copy_skip_import_key_narrative)
            TeeSkipDetailCopyKey.SKIP_OPERATION_ERROR_PATH ->
                CopyEntry.Text(R.string.tee_copy_skip_operation_error_path)
            TeeSkipDetailCopyKey.SKIP_PRUNING ->
                CopyEntry.Text(R.string.tee_copy_skip_pruning)
            TeeSkipDetailCopyKey.SKIP_BINDER_CHAIN ->
                CopyEntry.Text(R.string.tee_copy_skip_binder_chain)
            TeeSkipDetailCopyKey.SKIP_GRANT_DOMAIN ->
                CopyEntry.Text(R.string.tee_copy_skip_grant_domain)
            TeeSkipDetailCopyKey.SKIP_SYNTHETIC_GRANT_GRANTEE ->
                CopyEntry.Text(R.string.tee_copy_skip_synthetic_grant_grantee)
            TeeSkipDetailCopyKey.SKIP_SYNTHETIC_GRANT_ACCESS_VECTOR ->
                CopyEntry.Text(R.string.tee_copy_skip_synthetic_grant_access_vector)
            TeeSkipDetailCopyKey.SKIP_GRANT_SELF ->
                CopyEntry.Text(R.string.tee_copy_skip_grant_self)
            TeeSkipDetailCopyKey.SKIP_UPDATE_STALE ->
                CopyEntry.Text(R.string.tee_copy_skip_update_stale)
            TeeSkipDetailCopyKey.SKIP_POST_PROCESSING_PLATFORM ->
                CopyEntry.Text(R.string.tee_copy_skip_post_processing_platform)
            TeeSkipDetailCopyKey.SKIP_POST_PROCESSING_NO_KEYMINT ->
                CopyEntry.Text(R.string.tee_copy_skip_post_processing_no_keymint)
        }
    }
