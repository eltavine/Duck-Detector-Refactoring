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

import com.eltavine.duckdetector.features.tee.domain.copy.TeeEvidenceItemCopy
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeRowCopyKey

internal fun legacyKeystoreIndicatorCopy(artifacts: TeeScanArtifacts): TeeEvidenceItemCopy {
    val result = artifacts.legacyKeystorePath
    val key = when {
        result.suspiciousLeafIssuerSpki -> TeeIndicatorCopyKey.IND_LEGACY_LEAF_ISSUER_IDENTICAL_BODY
        result.certificateChainTooShort -> TeeIndicatorCopyKey.IND_LEGACY_CHAIN_NO_ISSUER_BODY
        result.hookLeafMissing -> TeeIndicatorCopyKey.IND_LEGACY_HOOK_NO_LEAF_BODY
        result.hookInstallFailed -> TeeIndicatorCopyKey.IND_LEGACY_HOOK_INSTALL_FAILED_BODY
        result.executionFailed -> TeeIndicatorCopyKey.IND_LEGACY_LIFECYCLE_FAILED_BODY
        else -> TeeIndicatorCopyKey.IND_LEGACY_PATH_DIVERGED_BODY
    }
    return evidenceCopy(TeeRowCopyKey.ROW_LEGACY_KEYSTORE, copyMessage(key))
}
