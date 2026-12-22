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

package com.eltavine.duckdetector.core.ui

import java.util.Date
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagnosticExportTest {
    @Test fun filenamesIdentifySourceAndCannotAddPathSegments() {
        for ((isolated, process) in listOf(true to "isolated", false to "main")) {
            val name = heapFileName(" Pixel 7/Pro ", 34, 1219, isolated, Date(0))
            assertTrue(name.startsWith("duck_detector_${process}_heap_Pixel_7_Pro_api34_v1219_"))
            assertTrue(name.endsWith("_000.hprof"))
        }
    }
}
