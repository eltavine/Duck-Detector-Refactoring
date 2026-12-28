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

package com.eltavine.duckdetector.features.zygisk.data.fdtrap

import com.eltavine.duckdetector.features.zygisk.domain.ZygiskFdTrapDetailKind

data class ZygiskFdTrapDetectionResult(
    val available: Boolean,
    val detected: Boolean,
    val resultCode: Int,
    val methodName: String,
    val summary: String,
    val detail: String,
    val error: String? = null,
    val detailKind: ZygiskFdTrapDetailKind = ZygiskFdTrapDetailKind.RAW,
    val detailParameter: String = "",
) {
    companion object {
        fun fromResultCode(
            resultCode: Int,
            detail: String,
            error: String? = null,
            detailKind: ZygiskFdTrapDetailKind = ZygiskFdTrapDetailKind.RAW,
            detailParameter: String = "",
        ): ZygiskFdTrapDetectionResult {
            return when (resultCode) {
                ZygiskFdTrapNativeBridge.RESULT_CLEAN -> ZygiskFdTrapDetectionResult(
                    available = true,
                    detected = false,
                    resultCode = resultCode,
                    methodName = "Clean",
                    summary = "Clean",
                    detail = detail,
                    error = error,
                    detailKind = detailKind,
                    detailParameter = detailParameter,
                )

                ZygiskFdTrapNativeBridge.RESULT_EBADF -> ZygiskFdTrapDetectionResult(
                    available = true,
                    detected = true,
                    resultCode = resultCode,
                    methodName = "EBADF",
                    summary = "Closed during specialization",
                    detail = detail,
                    error = error,
                    detailKind = detailKind,
                    detailParameter = detailParameter,
                )

                ZygiskFdTrapNativeBridge.RESULT_CORRUPTION -> ZygiskFdTrapDetectionResult(
                    available = true,
                    detected = true,
                    resultCode = resultCode,
                    methodName = "Corruption",
                    summary = "Trap signature mismatch",
                    detail = detail,
                    error = error,
                    detailKind = detailKind,
                    detailParameter = detailParameter,
                )

                ZygiskFdTrapNativeBridge.RESULT_PROCFS_ANOMALY -> ZygiskFdTrapDetectionResult(
                    available = true,
                    detected = true,
                    resultCode = resultCode,
                    methodName = "Procfs anomaly",
                    summary = "Descriptor state drift",
                    detail = detail,
                    error = error,
                    detailKind = detailKind,
                    detailParameter = detailParameter,
                )

                else -> ZygiskFdTrapDetectionResult(
                    available = false,
                    detected = false,
                    resultCode = resultCode,
                    methodName = "Unavailable",
                    summary = when (resultCode) {
                        ZygiskFdTrapNativeBridge.RESULT_BIND_FAILED -> "Service bind failed"
                        ZygiskFdTrapNativeBridge.RESULT_TIMEOUT -> "Service timeout"
                        ZygiskFdTrapNativeBridge.RESULT_NATIVE_UNAVAILABLE -> "Native helper unavailable"
                        ZygiskFdTrapNativeBridge.RESULT_SKIPPED -> "Skipped"
                        else -> "Unavailable"
                    },
                    detail = detail,
                    error = error,
                    detailKind = detailKind,
                    detailParameter = detailParameter,
                )
            }
        }
    }
}
