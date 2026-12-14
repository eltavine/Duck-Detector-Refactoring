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

import com.eltavine.duckdetector.capability.bindertiming.data.BinderTimingSnapshot
import com.eltavine.duckdetector.capability.bindertiming.data.LegacyBinderTarget
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import org.junit.Assert.assertEquals
import org.junit.Test

class SuiBinderTimingProbeTest {
    @Test fun strictOriginalSuiBoundary() {
        for (ratio in listOf(Math.nextDown(1.7), 1.7, Math.nextUp(1.7))) {
            val snapshot = BinderTimingSnapshot(
                20, 20, mapOf(LegacyBinderTarget.SUI to ratio),
                mapOf(LegacyBinderTarget.SUI to LegacyBinderTarget.SUI.exceeds(ratio)),
            )
            assertEquals(
                if (ratio > 1.7) SuiSignalState.TIMING_ANOMALY else SuiSignalState.NOT_OBSERVED,
                SuiBinderTimingProbe.describe(snapshot).state,
            )
        }
    }

    @Test fun incompleteTimingAndUnrelatedPositivesAreNotSui() {
        val partial = BinderTimingSnapshot(19, 19, emptyMap(), emptyMap())
        assertEquals(SuiSignalState.UNAVAILABLE, SuiBinderTimingProbe.describe(partial).state)
        val unrelated = BinderTimingSnapshot(
            20, 20,
            mapOf(LegacyBinderTarget.SUI to 1.0, LegacyBinderTarget.LSPOSED to 3.0),
            mapOf(LegacyBinderTarget.SUI to false, LegacyBinderTarget.LSPOSED to true),
        )
        assertEquals(SuiSignalState.NOT_OBSERVED, SuiBinderTimingProbe.describe(unrelated).state)
    }
}
