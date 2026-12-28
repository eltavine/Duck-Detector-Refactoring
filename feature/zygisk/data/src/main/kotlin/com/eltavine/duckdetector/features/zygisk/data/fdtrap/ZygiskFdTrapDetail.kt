/* SPDX-License-Identifier: Apache-2.0 */
package com.eltavine.duckdetector.features.zygisk.data.fdtrap

import com.eltavine.duckdetector.features.zygisk.domain.ZygiskFdTrapDetailKind

/**
 * Snapshot of the last diagnostic emitted by the FD-trap helper. [text] is the canonical
 * evidence string; [kind] only classifies fixed DuckDetector explanations for presentation.
 */
data class ZygiskFdTrapDetail(
    val text: String,
    val kind: ZygiskFdTrapDetailKind = ZygiskFdTrapDetailKind.RAW,
    val parameter: String = "",
)
