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

import android.os.Build
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateSubcomponentProbeTest {

    private val probe = UpdateSubcomponentProbe()

    @Test
    fun `api 33 key does not exist numeric code marks key not found style failure`() {
        val result = probe.classifySetKeyEntryFailure(
            throwable = RuntimeException("opaque keystore failure"),
            apiLevel = Build.VERSION_CODES.TIRAMISU,
            numericErrorCodeExtractor = { UpdateSubcomponentProbe.ERROR_KEY_DOES_NOT_EXIST },
        )

        assertTrue(result.executed)
        assertFalse(result.updateSucceeded)
        assertTrue(result.keyNotFoundStyleFailure)
    }

    @Test
    fun `api 33 other numeric error code stays executed without key not found flag`() {
        val result = probe.classifySetKeyEntryFailure(
            throwable = RuntimeException("KEY_NOT_FOUND error 7 in misleading message"),
            apiLevel = Build.VERSION_CODES.TIRAMISU,
            numericErrorCodeExtractor = { 4 },
        )

        assertTrue(result.executed)
        assertFalse(result.updateSucceeded)
        assertFalse(result.keyNotFoundStyleFailure)
    }

    @Test
    fun `api 33 failure without typed KeyStoreException reports not completed`() {
        val result = probe.classifySetKeyEntryFailure(
            throwable = IllegalStateException("KEY_NOT_FOUND"),
            apiLevel = Build.VERSION_CODES.TIRAMISU,
            numericErrorCodeExtractor = { null },
        )

        assertFalse(result.executed)
        assertFalse(result.updateSucceeded)
        assertFalse(result.keyNotFoundStyleFailure)
        assertNotNull(result.probeError)
    }

    @Test
    fun `pre api 33 failure reports not completed instead of parsing message text`() {
        val result = probe.classifySetKeyEntryFailure(
            throwable = RuntimeException("KEY_NOT_FOUND error 7"),
            apiLevel = Build.VERSION_CODES.S_V2,
            numericErrorCodeExtractor = { UpdateSubcomponentProbe.ERROR_KEY_DOES_NOT_EXIST },
        )

        assertFalse(result.executed)
        assertFalse(result.updateSucceeded)
        assertFalse(result.keyNotFoundStyleFailure)
        assertNotNull(result.probeError)
    }
}
