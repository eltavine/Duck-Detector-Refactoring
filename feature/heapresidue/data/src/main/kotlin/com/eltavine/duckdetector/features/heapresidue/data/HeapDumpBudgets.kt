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

package com.eltavine.duckdetector.features.heapresidue.data

import java.io.InputStream
import java.io.OutputStream

internal object HeapDumpBudgets {
    const val PARSE_BUDGET_BYTES: Long = 256L * 1024 * 1024
}

/** Keep the same bounded stream for manual captures without materializing the heap in RAM. */
internal fun copyHeapSnapshot(
    input: InputStream,
    output: OutputStream,
    limit: Long = HeapDumpBudgets.PARSE_BUDGET_BYTES,
) {
    val buffer = ByteArray(64 * 1024)
    var total = 0L
    while (true) {
        val count = input.read(buffer)
        if (count < 0) break
        total += count
        check(total <= limit)
        output.write(buffer, 0, count)
    }
    check(total > 0)
}
