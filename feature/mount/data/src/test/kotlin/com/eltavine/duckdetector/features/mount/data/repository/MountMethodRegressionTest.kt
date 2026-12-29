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

package com.eltavine.duckdetector.features.mount.data.repository

import com.eltavine.duckdetector.capability.earlypreload.data.EarlyMountPreloadResult
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.mount.data.native.MountNativeBridge
import com.eltavine.duckdetector.features.mount.data.native.MountNativeFinding
import com.eltavine.duckdetector.features.mount.data.native.MountNativeSnapshot
import com.eltavine.duckdetector.features.mount.domain.MountMethodOutcome
import com.eltavine.duckdetector.features.mount.domain.toDetectorStatus
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test

class MountMethodRegressionTest {

    @Test
    fun `statx data mount id finding drives the cross-check method`() = runBlocking {
        val report = MountRepository(
            nativeBridge = FakeMountNativeBridge(
                MountNativeSnapshot(
                    available = true,
                    mountsReadable = true,
                    mountInfoReadable = true,
                    mapsReadable = true,
                    filesystemsReadable = true,
                    initNamespaceReadable = true,
                    statxSupported = true,
                    findings = listOf(
                        MountNativeFinding(
                            group = "CONSISTENCY",
                            severity = "DANGER",
                            label = "NativeTest data/data mount ID",
                            value = "Literal mount ID differs",
                            detail = "fixture",
                            kind = "STATX_DATA_MOUNT_ID",
                        ),
                    ),
                ),
            ),
            preloadResultProvider = { EarlyMountPreloadResult.empty() },
        ).scan()

        val method = report.methods.single { it.label == "statx cross-check" }
        assertEquals(MountMethodOutcome.DANGER, method.outcome)
        assertEquals("Literal mount ID differs", method.summary)
        assertEquals(1, report.dangerFindings.count { it.label == "NativeTest data/data mount ID" })
        assertEquals(DetectorStatus.danger(), report.toDetectorStatus())
    }

    private class FakeMountNativeBridge(
        private val snapshot: MountNativeSnapshot,
    ) : MountNativeBridge() {
        override fun collectSnapshot(): MountNativeSnapshot = snapshot
    }
}
