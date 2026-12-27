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

package com.eltavine.duckdetector.features.tee.data.verification.keystore

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import com.eltavine.duckdetector.capability.attestation.data.AndroidKeyStoreTools
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Reference-device test for the production Binder path and temporary key lifetime. */
@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = 31)
class OperationErrorPathRuntimeTest {
    @Test
    fun enforcesOperationOrderAndReleasesTemporaryKeys() {
        val store = AndroidKeyStoreTools.loadKeyStore()
        fun aliases() = store.aliases().toList().filter { it.startsWith("duck_operation_") }.toSet()
        val before = aliases()
        repeat(2) {
            val result = OperationErrorPathProbe().inspect()
            Log.i("OperationPathTest", result.detail)
            assertEquals("Leaked probe key", before, aliases())
            assertTrue(result.detail, result.executed && result.createOperationSucceeded)
            assertEquals(result.detail, true, result.oversizedUpdateRejected)
            assertEquals(result.detail, true, result.abortInvalidatedHandle)
            assertEquals(result.detail, GcmAadOrder.ENFORCED, result.gcmAadOrder)
        }
    }
}
