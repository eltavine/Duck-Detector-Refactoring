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

package com.eltavine.duckdetector.features.tee.data.verification.strongbox

import com.eltavine.duckdetector.features.tee.data.verification.certificate.loadChain
import javax.security.auth.x500.X500Principal
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StrongBoxCertificateChainTest {
    @Test
    fun `StrongBox markers are case insensitive and may appear outside the organization`() {
        for (subject in listOf("CN=Android sTrOnGbOx", "2.5.4.12=StrongBox,2.5.4.5=1234", "O=StrongBox")) {
            assertTrue(hasStrongBoxIntermediateSubjectMarker(listOf(X500Principal(subject).encoded)))
        }
    }

    @Test
    fun `TEE names malformed DER and absent subjects do not identify StrongBox`() {
        assertFalse(hasStrongBoxIntermediateSubjectMarker(listOf(X500Principal("O=TEE").encoded)))
        assertFalse(hasStrongBoxIntermediateSubjectMarker(listOf(byteArrayOf(1, 2, 3))))
        assertFalse(hasStrongBoxIntermediateSubjectMarker(emptyList()))
    }

    @Test
    fun `only intermediate subjects count in the dedicated StrongBox chain`() {
        val factory = loadChain("factory-strongbox.pem")
        val assessment = assessStrongBoxIntermediateSubject(factory)
        assertNull(assessment.hardFailure)
        assertNull(assessment.warning)

        val tee = loadChain("factory-sony.pem")
        assertTrue(assessStrongBoxIntermediateSubject(tee).hardFailure.orEmpty().contains("no intermediate"))
        assertTrue(assessStrongBoxIntermediateSubject(listOf(factory[1], tee[1], factory[2]))
            .hardFailure.orEmpty().contains("no intermediate"))
    }

    @Test
    fun `missing and incomplete chains remain unavailable`() {
        val leaf = loadChain("factory-strongbox.pem").first()
        for (chain in listOf(emptyList(), listOf(leaf))) {
            val assessment = assessStrongBoxIntermediateSubject(chain)
            assertNull(assessment.hardFailure)
            assertTrue(assessment.warning.orEmpty().contains("unavailable or incomplete"))
        }
    }
}
