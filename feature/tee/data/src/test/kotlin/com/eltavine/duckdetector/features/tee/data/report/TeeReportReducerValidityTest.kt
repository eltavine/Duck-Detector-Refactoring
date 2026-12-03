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

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustResult
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityIssue
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityIssueKind
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityPolicyStatus
import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.features.tee.data.verification.crl.RevokedCertificate
import com.eltavine.duckdetector.features.tee.domain.TeeRkpState
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeReportReducerValidityTest {

    private val reducer = TeeReportReducer()

    @Test
    fun `valid chain omits certificate validity row`() {
        val report = reducer.reduce(baseArtifacts())

        assertEquals(TeeVerdict.CONSISTENT, report.verdict)
        assertFalse(
            report.sections.single { it.title == "Trust" }.items.any { it.title == "Certificate validity" },
        )
    }

    @Test
    fun `expired legacy google factory chain stays consistent and notes expiry as info`() {
        val report = reducer.reduce(
            baseArtifacts(
                trust = CertificateTrustResult(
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
                        CertificateValidityIssue(
                            certificateIndex = 2,
                            kind = CertificateValidityIssueKind.EXPIRED,
                            policyStatus = CertificateValidityPolicyStatus.EXEMPT_LEGACY_FACTORY_EXPIRY,
                            failureName = "CertificateExpiredException",
                            summary = "Certificate 3 expired (legacy Google factory chain; trusted unless revoked).",
                        ),
                    ),
                ),
            ),
        )

        assertEquals(TeeVerdict.CONSISTENT, report.verdict)
        assertEquals(0, report.tamperScore)
        assertEquals(TeeSignalLevel.PASS, report.localTrustChainLevel)
        val trustItems = report.sections.single { it.title == "Trust" }.items
        assertEquals(TeeSignalLevel.PASS, trustItems.single { it.title == "Trust root" }.level)
        val validityRow = trustItems.single { it.title == "Certificate validity" }
        assertEquals(TeeSignalLevel.INFO, validityRow.level)
        assertTrue(validityRow.body.contains("Cert 2, Cert 3"))
        assertTrue(validityRow.body.contains("trusted per Google policy unless revoked", ignoreCase = true))
        assertTrue(report.exportText.contains("Certificate validity:"))
    }

    @Test
    fun `expired legacy google factory chain still becomes tampered when revoked on crl`() {
        val report = reducer.reduce(
            baseArtifacts(
                trust = CertificateTrustResult(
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
                ),
                crlRevokedCertificates = listOf(
                    RevokedCertificate(
                        serial = "deadbeef",
                        reason = "KEY_COMPROMISE",
                    ),
                ),
            ),
        )

        assertEquals(TeeVerdict.TAMPERED, report.verdict)
    }

    @Test
    fun `enforced rkp certificate expiry invalidates the chain`() {
        val report = reducer.reduce(
            baseArtifacts(
                trust = CertificateTrustResult(
                    trustRoot = TeeTrustRoot.GOOGLE,
                    chainLength = 4,
                    chainSignatureValid = true,
                    googleRootMatched = true,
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
                ),
                rkp = TeeRkpState(
                    provisioned = true,
                    serverSigned = true,
                    validityDays = 30,
                ),
            ),
        )

        assertEquals(TeeVerdict.TAMPERED, report.verdict)
        assertEquals(28, report.tamperScore)
        assertEquals(TeeSignalLevel.FAIL, report.localTrustChainLevel)
        val trustItems = report.sections.single { it.title == "Trust" }.items
        assertEquals(TeeSignalLevel.FAIL, trustItems.single { it.title == "Trust root" }.level)
        assertEquals(TeeSignalLevel.FAIL, trustItems.single { it.title == "RKP" }.level)
        assertEquals(TeeSignalLevel.FAIL, trustItems.single { it.title == "Main certificate chain" }.level)
        assertEquals(TeeSignalLevel.WARN, trustItems.single { it.title == "Certificate validity" }.level)
    }

    @Test
    fun `an enforced validity failure rejects a chain while exempt expiry remains informational`() {
        val report = reducer.reduce(
            baseArtifacts(
                trust = CertificateTrustResult(
                    trustRoot = TeeTrustRoot.GOOGLE,
                    chainLength = 3,
                    chainSignatureValid = true,
                    googleRootMatched = true,
                    legacyFactoryChain = true,
                    validityIssues = listOf(
                        CertificateValidityIssue(
                            certificateIndex = 0,
                            kind = CertificateValidityIssueKind.NOT_YET_VALID,
                            policyStatus = CertificateValidityPolicyStatus.ENFORCED,
                            failureName = "CertificateNotYetValidException",
                            summary = "Certificate 1 validity issue: CertificateNotYetValidException.",
                        ),
                        CertificateValidityIssue(
                            certificateIndex = 1,
                            kind = CertificateValidityIssueKind.EXPIRED,
                            policyStatus = CertificateValidityPolicyStatus.EXEMPT_LEGACY_FACTORY_EXPIRY,
                            failureName = "CertificateExpiredException",
                            summary = "Certificate 2 expired (legacy Google factory chain; trusted unless revoked).",
                        ),
                    ),
                ),
            ),
        )

        assertEquals(TeeVerdict.TAMPERED, report.verdict)
        assertEquals(28, report.tamperScore)
        val validityRow = report.sections.single { it.title == "Trust" }.items
            .single { it.title == "Certificate validity" }
        assertEquals(TeeSignalLevel.WARN, validityRow.level)
        assertTrue(validityRow.body.contains("CertificateNotYetValidException"))
        assertTrue(validityRow.body.contains("Cert 2"))
    }
}
