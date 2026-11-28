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

package com.eltavine.duckdetector.features.bootloader.data.repository

import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustResult
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityIssue
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityIssueKind
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityPolicyStatus
import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFindingSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BootloaderSeverityRulesTest {

    @Test
    fun `zero length trust chain maps to danger`() {
        val severity = BootloaderSeverityRules.trustRootSeverity(
            CertificateTrustResult(
                trustRoot = TeeTrustRoot.UNKNOWN,
                chainLength = 0,
            ),
        )

        assertEquals(BootloaderFindingSeverity.DANGER, severity)
    }

    @Test
    fun `unknown trust root maps to danger even when signatures are otherwise clean`() {
        val severity = BootloaderSeverityRules.trustRootSeverity(
            CertificateTrustResult(
                trustRoot = TeeTrustRoot.UNKNOWN,
                chainLength = 2,
                chainSignatureValid = true,
            ),
        )

        assertEquals(BootloaderFindingSeverity.DANGER, severity)
    }

    @Test
    fun `key pair generation failure is treated as critical attestation failure`() {
        assertTrue(
            BootloaderSeverityRules.isKeyPairGenerationFailure(
                "failed to generate a key pair"
            ),
        )
        assertFalse(
            BootloaderSeverityRules.isKeyPairGenerationFailure(
                "Attestation collection failed"
            ),
        )
    }

    @Test
    fun `exempt legacy google factory expiry keeps trust root safe while enforced expiry is danger`() {
        val exemptTrust = CertificateTrustResult(
            trustRoot = TeeTrustRoot.GOOGLE,
            chainLength = 3,
            chainSignatureValid = true,
            googleRootMatched = true,
            legacyFactoryChain = true,
            validityIssues = listOf(
                CertificateValidityIssue(
                    certificateIndex = 1,
                    kind = CertificateValidityIssueKind.EXPIRED,
                    policyStatus = CertificateValidityPolicyStatus.EXEMPT_LEGACY_FACTORY_EXPIRY,
                    failureName = "CertificateExpiredException",
                    summary = "Certificate 2 expired (legacy Google factory chain; trusted unless revoked).",
                ),
            ),
        )
        val enforcedTrust = exemptTrust.copy(
            legacyFactoryChain = false,
            rkpIndicatorsPresent = true,
            validityIssues = listOf(
                CertificateValidityIssue(
                    certificateIndex = 1,
                    kind = CertificateValidityIssueKind.EXPIRED,
                    policyStatus = CertificateValidityPolicyStatus.ENFORCED,
                    failureName = "CertificateExpiredException",
                    summary = "Certificate 2 validity issue: CertificateExpiredException.",
                ),
            ),
        )

        assertEquals(BootloaderFindingSeverity.SAFE, BootloaderSeverityRules.trustRootSeverity(exemptTrust))
        assertEquals(BootloaderFindingSeverity.DANGER, BootloaderSeverityRules.trustRootSeverity(enforcedTrust))
        assertTrue(trustRootDetail(exemptTrust).contains("trusted unless revoked", ignoreCase = true))
        assertTrue(buildChainDetail(exemptTrust).contains("trusted unless revoked", ignoreCase = true))
    }
}
