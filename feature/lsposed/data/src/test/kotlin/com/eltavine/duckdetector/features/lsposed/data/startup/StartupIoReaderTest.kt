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

package com.eltavine.duckdetector.features.lsposed.data.startup

import com.eltavine.duckdetector.features.lsposed.domain.StartupIoCounters
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class StartupIoReaderTest {
    @Test fun `parser requires exactly one nonnegative decimal for each counter`() {
        assertEquals(StartupIoCounters(4294967296L, 2), parseStartupIo("syscw: 2\nrchar: 7\nsyscr: 4294967296\n"))
        for (field in listOf("", "-1", "+2", "1.0", "0x1", "9223372036854775808", "1\nsyscw: 1")) {
            assertThrows(IllegalArgumentException::class.java) { parseStartupIo("syscr: 4\nsyscw: $field") }
        }
        assertThrows(IllegalArgumentException::class.java) { parseStartupIo("syscw: 4") }
    }
}
