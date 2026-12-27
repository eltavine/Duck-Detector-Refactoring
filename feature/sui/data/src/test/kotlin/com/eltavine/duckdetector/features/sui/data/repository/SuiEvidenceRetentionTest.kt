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

import com.eltavine.duckdetector.capability.helperprocess.data.zygotenext.ZygoteNextProbeResult
import com.eltavine.duckdetector.capability.helperprocess.data.zygotenext.ZygoteNextSuiMountSnapshot
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalDetail
import com.eltavine.duckdetector.features.sui.domain.SuiSignalLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class SuiEvidenceRetentionTest {
    @Test fun descriptorFailureDoesNotEraseNonNullBinder() {
        val positive = SuiProbes.directResult(true, true)
        assertEquals(SuiSignalState.DETECTED, positive.state)
        val failed = SuiProbes.withDescriptorEvidence(positive) { throw SecurityException() }
        assertEquals(SuiSignalState.DETECTED, failed.state)
        assertTrue(failed.detail.contains("SecurityException"))
        assertEquals(SuiSignalState.DETECTED,
            SuiProbes.withDescriptorEvidence(positive) { SuiSignalDetail.Raw("Unexpected descriptor") }.state)
        assertEquals(SuiSignalState.UNAVAILABLE, SuiProbes.directResult(true, false).state)
        assertEquals(SuiSignalState.NOT_OBSERVED, SuiProbes.directResult(false, false).state)
    }

    @Test fun completedPositiveSurvivesLaterCarrierFailure() = runBlocking {
        val label = SuiSignalLabel.Isolated(SuiSignalLabel.Raw("Legacy raw Binder"))
        val positive = typedSignal(label, SuiSignalDetail.Raw("callback"), SuiSignalState.DETECTED)
        val rows = collectIndependent(
            label to { listOf(positive) },
            typedLabel("Isolated passive coverage") to { throw java.util.concurrent.TimeoutException() },
            typedLabel("Later probe") to {
                listOf(typedSignal(typedLabel("Later probe"), SuiSignalDetail.Raw("ok"), SuiSignalState.NOT_OBSERVED))
            },
        )
        assertEquals(positive, rows[0])
        assertEquals(SuiSignalState.UNAVAILABLE, rows[1].state)
        assertEquals(SuiSignalState.NOT_OBSERVED, rows[2].state)
    }

    @Test fun mountPositiveSurvivesUnavailableGenericSnapshot() {
        val snapshot = ZygoteNextSuiMountSnapshot(99001, listOf("12 3 0:1 / /apex/com.android.adbd/lib64/libsui_adbd_preload.so rw - ext4 x rw"), false)
        val result = ZygoteNextProbeResult.unavailable(37, "Generic fields malformed").copy(suiMountSnapshot = snapshot)
        assertEquals(SuiSignalState.ARTIFACT, SuiNativeMountProbe.describe(result, 10243).state)
        assertEquals(SuiSignalState.UNAVAILABLE,
            SuiNativeMountProbe.describe(result.copy(suiMountSnapshot = snapshot.copy(lines = emptyList())), 10243).state)
        assertEquals(SuiSignalState.UNAVAILABLE, SuiNativeMountProbe.describe(result, 99001).state)
    }


    @Test fun passiveStreamRetainsCompletedRowsOnTimeoutAndRejectsLateRows() {
        val buffer = IsolatedEvidenceBuffer()
        val positiveLabel = SuiSignalLabel.Isolated(typedLabel("Sui mount artifacts"))
        val laterLabel = SuiSignalLabel.Isolated(typedLabel("own_fd"))
        val positive = typedSignal(positiveLabel, SuiSignalDetail.Raw("fixture"), SuiSignalState.ARTIFACT)
        val later = typedSignal(laterLabel, SuiSignalDetail.Raw("fixture"), SuiSignalState.NOT_OBSERVED)
        assertFalse(buffer.add(10482, positive))
        assertTrue(buffer.add(99001, positive))
        assertFalse(buffer.add(99002, later))
        assertFalse(buffer.add(99001, positive))
        assertFalse(buffer.matchesCompletion(99001, 2))
        val expected = typedSignal(
            positiveLabel,
            SuiSignalDetail.IsolatedUid(99001, SuiSignalDetail.Raw("fixture")),
            SuiSignalState.ARTIFACT,
        )
        assertEquals("uid=99001; fixture", expected.detail)
        assertEquals(listOf(expected), buffer.close())
        assertFalse(buffer.add(99001, later))
        assertFalse(buffer.matchesCompletion(99001, 1))
    }

    @Test fun passiveStreamAcceptsCompletionOnlyForMatchingUidAndCount() {
        val buffer = IsolatedEvidenceBuffer()
        val row = typedSignal(
            SuiSignalLabel.Isolated(typedLabel("own_maps")),
            SuiSignalDetail.Raw("fixture"),
            SuiSignalState.NOT_OBSERVED,
        )
        assertTrue(buffer.add(99001, row))
        assertFalse(buffer.matchesCompletion(99002, 1))
        assertFalse(buffer.matchesCompletion(99001, 0))
        assertTrue(buffer.matchesCompletion(99001, 1))
        assertEquals(1, buffer.close().size)
    }

    @Test fun nativeMountShellNamesAreIgnored() {
        val snapshot = ZygoteNextSuiMountSnapshot(99001, listOf(
            "12 3 0:1 / /apex/com.android.adbd/lib64/libsui_adbd_preload.so.bak rw - ext4 x rw",
            "13 3 0:1 / /data/local/tmp/sui_shell_0123456789abcdef rw - ext4 x rw",
        ), true)
        val result = ZygoteNextProbeResult.unavailable(37, "Generic fields malformed").copy(suiMountSnapshot = snapshot)
        assertEquals(SuiSignalState.NOT_OBSERVED, SuiNativeMountProbe.describe(result, 10243).state)
        assertEquals(SuiSignalState.NOT_OBSERVED,
            SuiNativeMountProbe.describe(result.copy(suiMountSnapshot = snapshot.copy(lines = snapshot.lines.take(1))), 10243).state)
    }

    @Test fun bindingFailureAlwaysAttemptsCleanup() = runBlocking {
        for (bind in listOf<() -> Boolean>({ true }, { false }, { throw SecurityException() })) {
            var cleaned = 0
            SuiIsolatedProbe.withBindingCleanup(bind, { cleaned++ }) { Unit }
            assertEquals(1, cleaned)
        }
        var cleaned = 0
        SuiIsolatedProbe.withBindingCleanup({ false }, { cleaned++; throw IllegalArgumentException() }) { Unit }
        assertEquals(1, cleaned)
    }

    @Test fun cancelledBindingCollectionStillCleansConnection() = runBlocking {
        var cleaned = 0
        try {
            SuiIsolatedProbe.withBindingCleanup({ true }, { cleaned++ }) {
                throw kotlinx.coroutines.CancellationException("fixture")
            }
            fail("Cancellation must propagate")
        } catch (_: kotlinx.coroutines.CancellationException) {
            assertEquals(1, cleaned)
        }
    }

    private fun typedLabel(text: String): SuiSignalLabel = SuiSignalLabel.Raw(text)
}
