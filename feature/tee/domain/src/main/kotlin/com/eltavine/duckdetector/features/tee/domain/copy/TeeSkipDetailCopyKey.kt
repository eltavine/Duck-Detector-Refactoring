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

package com.eltavine.duckdetector.features.tee.domain.copy

/**
 * Fixed explanations for expensive probes that were deliberately skipped.
 *
 * These are typed rather than raw details so the skip reason is localized independently from
 * diagnostic strings that carry actual probe failures.
 */
enum class TeeSkipDetailCopyKey : TeeCopyKey {
    SKIP_IMPORT_KEY_NARRATIVE,
    SKIP_OPERATION_ERROR_PATH,
    SKIP_PRUNING,
    SKIP_BINDER_CHAIN,
    SKIP_GRANT_DOMAIN,
    SKIP_SYNTHETIC_GRANT_GRANTEE,
    SKIP_SYNTHETIC_GRANT_ACCESS_VECTOR,
    SKIP_GRANT_SELF,
    SKIP_UPDATE_STALE,
    SKIP_POST_PROCESSING_PLATFORM,
    SKIP_POST_PROCESSING_NO_KEYMINT,
}
