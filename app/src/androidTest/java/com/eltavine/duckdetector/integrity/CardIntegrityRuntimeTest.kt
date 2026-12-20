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

package com.eltavine.duckdetector.integrity

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.eltavine.duckdetector.core.detector.Detector
import com.eltavine.duckdetector.core.native.NativeArtMethodIntegrityBridge as Art
import com.eltavine.duckdetector.core.report.DetectorHeadline
import com.eltavine.duckdetector.sdk.DuckDetector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** On a stock image, exercise JNI resolution without running any detector or requesting consent. */
@RunWith(AndroidJUnit4::class)
class CardIntegrityRuntimeTest {
    private interface EmptyMarker

    @Test
    fun verifyCardCoverageAndLookupRecovery() {
        val baseline = Art.auditSelfArtMethods()
        Log.i("CardIntegrity", "Baseline flags=$baseline")
        assumeTrue("This runtime does not expose a supported layout", baseline != Art.FLAG_UNSUPPORTED)
        assertEquals("Unexpected baseline flags", Art.FLAG_NONE, baseline)

        // An empty marker interface declares zero constructors and methods, exercising partial recovery.
        val partial = Art.auditSelfArtMethods(arrayOf(EmptyMarker::class.java))
        assertTrue(partial and Art.FLAG_PARTIAL != 0)
        val models = DuckDetector.detectors.map { loadingModel(it) }
        assertTrue(models.isNotEmpty())
        for (model in models) {
            assertEquals(Art.FLAG_NONE, Art.auditSelfArtMethods(arrayOf(model)))
        }
        assertEquals(Art.FLAG_NONE, Art.auditSelfArtMethods(models.toTypedArray()))
        Log.i("CardIntegrity", "Checked ${models.size} models and partial lookup recovery")
    }

    private fun <R : Any, M : DetectorHeadline> loadingModel(detector: Detector<R, M>): Class<*> =
        detector.describe(detector.loadingReport()).javaClass
}
