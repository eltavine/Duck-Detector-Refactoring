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

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OversizedChallengeProbeTest {
    class PlatformException(private val code: Int) : Exception() {
        fun getErrorCode(): Int = code
    }

    class UnreadableException : Exception()

    @Test
    fun `only the platform raw invalid input length code confirms rejection`() {
        val type = PlatformException::class.java
        assertTrue(OversizedChallengeProbe.isRawLengthRejection(Exception(PlatformException(-21)), type))
        assertFalse(OversizedChallengeProbe.isRawLengthRejection(PlatformException(-1), type))
        assertFalse(OversizedChallengeProbe.isRawLengthRejection(IllegalArgumentException("invalid length"), type))
        assertFalse(OversizedChallengeProbe.isRawLengthRejection(UnreadableException(), UnreadableException::class.java))
    }
}
