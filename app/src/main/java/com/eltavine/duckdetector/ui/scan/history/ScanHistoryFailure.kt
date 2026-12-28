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

package com.eltavine.duckdetector.ui.scan.history

import java.io.IOException

/** Stable categories of scan-history storage failures; never persisted as display text. */
internal enum class ScanHistoryFailureKind {
    SAVE,
    LOAD,
    CREATE_DIRECTORY,
}

/**
 * A storage failure kept separate from user-facing copy.
 *
 * [rawDetail] is an operating-system or runtime diagnostic. It is shown verbatim and is never
 * translated or written to the append-only history file.
 */
internal data class ScanHistoryFailure(
    val kind: ScanHistoryFailureKind,
    val rawDetail: String? = null,
) {
    companion object {
        fun from(kind: ScanHistoryFailureKind, error: IOException): ScanHistoryFailure =
            ScanHistoryFailure(kind, error.message)
    }
}
