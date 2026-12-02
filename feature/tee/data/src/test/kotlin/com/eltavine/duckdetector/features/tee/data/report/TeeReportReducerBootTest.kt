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

import com.eltavine.duckdetector.capability.attestation.data.BootConsistencyResult
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidationStatus
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityIssue
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityIssueKind
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityPolicyStatus
import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.features.tee.data.verification.crl.RevokedCertificate
import com.eltavine.duckdetector.features.tee.domain.toDetectorStatus
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.capability.helperprocess.data.IsolatedVbmetaRead
import com.eltavine.duckdetector.features.tee.data.verification.certificate.ChainStructureResult
import com.eltavine.duckdetector.features.tee.data.verification.keystore.PureCertificateSecurityLevelResult
import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeReportReducerBootTest {

    private val reducer = TeeReportReducer()

    @Test
    fun `reference requires launch api and coherent trusted hardware attestation`() {
        val base = baseArtifacts()
        val hash = "ab".repeat(32)
        val snapshot = base.snapshot.copy(rootOfTrust = base.snapshot.rootOfTrust!!.copy(verifiedBootHashHex = hash))
        val trust = base.trust
        val crl = base.crl
        assertEquals(hash, IsolatedVbmetaObservation.trustedReference(snapshot, trust, crl, 34, CertificateValidationStatus.VERIFIED))
        for (status in listOf(CertificateValidationStatus.INVALID, CertificateValidationStatus.INCONCLUSIVE)) {
            assertEquals(null, IsolatedVbmetaObservation.trustedReference(snapshot, trust, crl, 34, status))
        }
        for (api in listOf(null, 29, 33)) {
            assertEquals(null, IsolatedVbmetaObservation.trustedReference(snapshot, trust, crl, api, CertificateValidationStatus.VERIFIED))
        }
        for (invalid in listOf(
            snapshot.copy(challengeVerified = false),
            snapshot.copy(keymasterTier = TeeTier.SOFTWARE),
            snapshot.copy(rootOfTrust = snapshot.rootOfTrust!!.copy(deviceLocked = false)),
            snapshot.copy(rootOfTrust = snapshot.rootOfTrust!!.copy(verifiedBootHashHex = "0".repeat(64))),
            snapshot.copy(rootOfTrust = snapshot.rootOfTrust!!.copy(verifiedBootHashHex = "ab".repeat(64))),
        )) {
            assertEquals(null, IsolatedVbmetaObservation.trustedReference(invalid, trust, crl, 34, CertificateValidationStatus.VERIFIED))
        }
        val expired = CertificateValidityIssue(0, CertificateValidityIssueKind.EXPIRED,
            CertificateValidityPolicyStatus.ENFORCED, "Expired", "expired")
        for (invalidTrust in listOf(
            trust.copy(googleRootMatched = false),
            trust.copy(chainSignatureValid = false),
            trust.copy(issuerMismatches = listOf("mismatch")),
            trust.copy(validityIssues = listOf(expired)),
        )) {
            assertEquals(null, IsolatedVbmetaObservation.trustedReference(snapshot, invalidTrust, crl, 34, CertificateValidationStatus.VERIFIED))
        }
        assertEquals(null, IsolatedVbmetaObservation.trustedReference(snapshot, trust,
            crl.copy(revokedCertificates = listOf(RevokedCertificate("01", "revoked"))), 34, CertificateValidationStatus.VERIFIED))
    }

    @Test
    fun `trusted hash detects double zero and independent isolated mismatch`() {
        val zero = "0".repeat(64)
        val hash = "ab".repeat(32)
        val remote = IsolatedVbmetaRead(99001, zero, "ok")
        assertEquals(IsolatedVbmetaState.UNAVAILABLE, IsolatedVbmetaObservation.compare(zero, remote).state)
        assertEquals(IsolatedVbmetaState.MISMATCH, IsolatedVbmetaObservation.compare(zero, remote, hash).state)
        assertEquals(IsolatedVbmetaState.MISMATCH, IsolatedVbmetaObservation.compare(null, remote, hash).state)
        assertEquals(IsolatedVbmetaState.UNAVAILABLE, IsolatedVbmetaObservation.compare(null, IsolatedVbmetaRead(99001, hash, "ok"), hash).state)
    }

    @Test
    fun `isolated digest compares only complete hex values and warns independently`() {
        val main = "ab".repeat(32)
        val same = IsolatedVbmetaObservation.compare(main, IsolatedVbmetaRead(99001, main.uppercase(), "ok"))
        assertEquals(IsolatedVbmetaState.MATCH, same.state)
        val diff = IsolatedVbmetaObservation.compare(main, IsolatedVbmetaRead(99001, "0".repeat(64), "ok"))
        assertEquals(IsolatedVbmetaState.MISMATCH, diff.state)
        val baseline = reducer.reduce(baseArtifacts())
        val report = reducer.reduce(baseArtifacts().copy(isolatedVbmeta = diff))
        assertEquals(baseline.supplementaryIndicatorCount + 1, report.supplementaryIndicatorCount)
        assertEquals(TeeSignalLevel.WARN, report.signals.single { it.label == "Boot" }.level)
        val hard = baseArtifacts(bootConsistency = BootConsistencyResult(vbmetaDigestMismatch = true))
        assertEquals(reducer.reduce(hard).tamperScore, reducer.reduce(hard.copy(isolatedVbmeta = diff)).tamperScore)
    }

    @Test
    fun `empty malformed and failed isolated reads stay informational`() {
        for (value in listOf(null, "", "0", "z".repeat(64))) {
            val observation = IsolatedVbmetaObservation.compare("ab".repeat(32), IsolatedVbmetaRead(99001, value, "test"))
            assertEquals(IsolatedVbmetaState.UNAVAILABLE, observation.state)
            val report = reducer.reduce(baseArtifacts().copy(isolatedVbmeta = observation))
            assertEquals(TeeSignalLevel.INFO, report.signals.single { it.label == "Boot" }.level)
            assertTrue(report.keystoreCoverageLimited)
            assertEquals(DetectorStatus.info(InfoKind.SUPPORT), report.toDetectorStatus())
            assertEquals(reducer.reduce(baseArtifacts()).tamperScore, report.tamperScore)
        }
    }

    @Test
    fun `readable runtime properties without comparison remain informational`() {
        val report = reducer.reduce(baseArtifacts(bootConsistency = BootConsistencyResult(
            runtimePropsAvailable = true,
            runtimeVbmetaDigest = "aabb",
            runtimeComparisonPerformed = false,
        )))

        assertEquals(TeeSignalLevel.INFO, report.signals.single { it.label == "Boot" }.level)
        val row = report.sections.single { it.title == "Attestation" }.items
            .single { it.title == "Boot consistency" }
        assertEquals(TeeSignalLevel.INFO, row.level)
        assertTrue(row.body.startsWith("State only"))
    }

    @Test
    fun `pure certificate top level and metadata security levels render as separate checks`() {
        val report = reducer.reduce(
            baseArtifacts(
                pureCertificateSecurityLevel = PureCertificateSecurityLevelResult(
                    executed = true,
                    securityLevelPresent = false,
                    metadataSecurityLevelPresent = true,
                    detail = "metadata keySecurityLevel present",
                ),
            ),
        )

        val checks = report.sections.single { it.title == "Checks" }.items
        assertTrue(checks.any {
            it.title == "Pure cert level" && it.body == "No security level exposed"
        })
        assertTrue(checks.any {
            it.title == "Pure cert metadata" && it.body == "Metadata security level exposed"
        })
    }

    @Test
    fun `provisioning layout anomaly becomes suspicious verdict`() {
        val report = reducer.reduce(
            baseArtifacts(
                chainStructure = ChainStructureResult(
                    chainLength = 4,
                    attestationExtensionCount = 1,
                    trustedAttestationIndex = 2,
                    provisioningIndex = 0,
                    provisioningConsistencyIssue = true,
                    detail = "provisioning",
                ),
            ),
        )

        assertEquals(TeeVerdict.SUSPICIOUS, report.verdict)
        assertTrue(report.sections.single { it.title == "Trust" }.items.any { it.title == "Chain layout" })
        assertTrue(report.summary.contains("adjacent", ignoreCase = true))
    }

    @Test
    fun `vbmeta digest mismatch becomes tampered verdict`() {
        val report = reducer.reduce(
            baseArtifacts(
                bootConsistency = BootConsistencyResult(
                    vbmetaDigestMismatch = true,
                    runtimePropsAvailable = true,
                    runtimeVbmetaDigest = "ffee",
                    detail = "Attested verifiedBootHash did not match ro.boot.vbmeta.digest.",
                ),
            ),
        )

        assertEquals(TeeVerdict.TAMPERED, report.verdict)
        assertTrue(report.signals.any { it.label == "Boot" && it.value == "Mismatch" })
        assertTrue(report.sections.single { it.title == "Attestation" }.items.any {
            it.title == "Boot consistency" && it.body.contains("Mismatch")
        })
    }

    @Test
    fun `verified state unlocked mismatch no longer creates a hard anomaly`() {
        val report = reducer.reduce(
            baseArtifacts(
                bootConsistency = BootConsistencyResult(
                    runtimePropsAvailable = true,
                    detail = "Attestation reported Verified while deviceLocked=false; AOSP allows this on approved test devices, so no anomaly was raised.",
                ),
            ),
        )

        assertEquals(TeeVerdict.CONSISTENT, report.verdict)
        assertTrue(report.sections.single { it.title == "Attestation" }.items.any {
            it.title == "Boot consistency" && it.body.contains("State only")
        })
    }

    @Test
    fun `zeroed verified boot hash becomes tampered verdict`() {
        val report = reducer.reduce(
            baseArtifacts(
                bootConsistency = BootConsistencyResult(
                    verifiedBootHashAllZeros = true,
                    runtimePropsAvailable = true,
                    detail = "Attested verifiedBootHash was all zeros.",
                ),
            ),
        )

        assertEquals(TeeVerdict.TAMPERED, report.verdict)
        assertTrue(report.sections.single { it.title == "Checks" }.items.any { it.title == "Indicators" })
    }
}
