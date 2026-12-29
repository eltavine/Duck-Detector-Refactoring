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


package com.eltavine.duckdetector.features.sui.data.repository

import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalDetail
import com.eltavine.duckdetector.features.sui.domain.SuiSignalLabel

/** A scan-local, bounded stream. Closing never discards accepted evidence. */
internal class IsolatedEvidenceBuffer {
    private var uid: Int? = null
    private var closed = false
    private val rows = linkedMapOf<String, SuiSignal>()

    @Synchronized
    fun add(callerUid: Int, row: SuiSignal): Boolean {
        val label = row.labelSemantics as? SuiSignalLabel.Isolated ?: return false
        if (closed || callerUid % 100000 !in 99000..99999 ||
            (uid != null && uid != callerUid) || rows.size >= 64 ||
            label.canonical() != row.label || row.label in rows || row.detail.length > 16000
        ) return false
        uid = callerUid
        val wrapped = SuiSignalDetail.IsolatedUid(
            callerUid,
            row.detailSemantics ?: SuiSignalDetail.Raw(row.detail),
        )
        rows[row.label] = row.copy(detail = wrapped.canonical(), detailSemantics = wrapped)
        return true
    }

    @Synchronized
    fun matchesCompletion(callerUid: Int, count: Int): Boolean =
        !closed && uid == callerUid && count in 1..64 && rows.size == count

    @Synchronized
    fun close(): List<SuiSignal> {
        closed = true
        return rows.values.toList()
    }
}
