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

import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import org.junit.Assert.assertEquals
import org.junit.Test

class OriginalLegacyRequestProbeTest {
    private val base = OriginalLegacyRequestProbe.Outcome(
        99001, true, 0x19, true, false, null, null,
    )

    @Test fun callbackDescriptorIsIndependentOfDirectBridge() {
        val positive = base.copy(callback = true, remoteDescriptor = "moe.shizuku.server.IShizukuService")
        assertEquals(SuiSignalState.DETECTED, OriginalLegacyRequestProbe.describe(positive).state)
        assertEquals(SuiSignalState.UNAVAILABLE,
            OriginalLegacyRequestProbe.describe(positive.copy(remoteDescriptor = "android.app.IActivityManager")).state)
    }

    @Test fun rejectionAndUnsupportedLayoutRemainDistinct() {
        assertEquals(SuiSignalState.NOT_OBSERVED,
            OriginalLegacyRequestProbe.describe(base.copy(error = "arbitrary diagnostic text", failure = OriginalLegacyRequestProbe.Failure.REPLY_DENIED)).state)
        assertEquals(SuiSignalState.UNSUPPORTED,
            OriginalLegacyRequestProbe.describe(base.copy(txCode = null, transacted = null,
                error = "arbitrary diagnostic text", failure = OriginalLegacyRequestProbe.Failure.UNSUPPORTED_LAYOUT)).state)
        assertEquals(SuiSignalState.UNAVAILABLE,
            OriginalLegacyRequestProbe.describe(base.copy(txCode = null, transacted = null,
                error = "arbitrary diagnostic text", failure = OriginalLegacyRequestProbe.Failure.PACKAGE_GATE)).state)
        assertEquals(SuiSignalState.UNAVAILABLE,
            OriginalLegacyRequestProbe.describe(base.copy(transacted = false)).state)
    }
}
