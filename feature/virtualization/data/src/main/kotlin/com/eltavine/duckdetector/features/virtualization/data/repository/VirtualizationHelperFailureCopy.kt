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

package com.eltavine.duckdetector.features.virtualization.data.repository

import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessFailureKind
import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessSnapshot
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyText
import com.eltavine.duckdetector.features.virtualization.domain.message
import com.eltavine.duckdetector.features.virtualization.domain.rawArg

/** Maps locally authored helper diagnostics to copy; unknown transport errors stay raw. */
internal fun helperFailureCopy(snapshot: HelperProcessSnapshot): VirtualizationCopyText? {
    val failure = snapshot.failure ?: return null
    return when (failure.kind) {
        HelperProcessFailureKind.TIMEOUT -> message(VirtualizationCopyId.METHOD_HELPER_TIMEOUT)
        HelperProcessFailureKind.NULL_BINDER -> message(VirtualizationCopyId.METHOD_HELPER_NULL_BINDER)
        HelperProcessFailureKind.PROFILE_MISMATCH -> {
            val expected = failure.detailArgs.getOrNull(0) ?: return null
            val actual = failure.detailArgs.getOrNull(1) ?: return null
            message(VirtualizationCopyId.METHOD_HELPER_PROFILE_MISMATCH, rawArg(expected), rawArg(actual))
        }
        HelperProcessFailureKind.BIND_ATTEMPTS_EXHAUSTED ->
            message(VirtualizationCopyId.METHOD_HELPER_BIND_ATTEMPTS_EXHAUSTED)
        HelperProcessFailureKind.BINDING_DIED -> message(VirtualizationCopyId.METHOD_HELPER_BINDING_DIED)
        HelperProcessFailureKind.BIND_FAILED -> message(VirtualizationCopyId.METHOD_HELPER_BIND_FAILED)
        HelperProcessFailureKind.BINDER_CALL_FAILED -> {
            val detail = failure.detailArgs.firstOrNull()?.takeIf { it.isNotBlank() }
            if (detail == null) {
                message(VirtualizationCopyId.METHOD_HELPER_BINDER_CALL_FAILED)
            } else {
                message(VirtualizationCopyId.METHOD_HELPER_BINDER_CALL_FAILED_WITH_DETAIL, rawArg(detail))
            }
        }
    }
}
