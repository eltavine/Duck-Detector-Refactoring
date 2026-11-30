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

package com.eltavine.duckdetector.features.lsposed.data.probes

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LegacyBinderThresholdTest {
    @Test fun strictOriginalBoundaries() {
        for (target in LegacyBinderTarget.entries) {
            assertEquals(if (target == LegacyBinderTarget.SUI) 1.7 else 1.4, target.cutoff, 0.0)
            assertEquals(false, target.exceeds(Math.nextDown(target.cutoff)))
            assertEquals(false, target.exceeds(target.cutoff))
            assertEquals(true, target.exceeds(Math.nextUp(target.cutoff)))
            for (invalid in listOf(0.0, -1.0, Double.NaN, Double.POSITIVE_INFINITY)) {
                assertNull(target.exceeds(invalid))
            }
        }
    }
}
