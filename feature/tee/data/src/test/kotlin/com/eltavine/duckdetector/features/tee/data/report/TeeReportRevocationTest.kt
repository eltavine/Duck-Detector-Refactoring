package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.features.tee.data.verification.crl.RevokedCertificate
import com.eltavine.duckdetector.features.tee.data.verification.crl.RevokedCertificateEvidenceKind
import com.eltavine.duckdetector.features.tee.data.verification.strongbox.StrongBoxBehaviorResult
import com.eltavine.duckdetector.features.tee.domain.TeeNetworkMode
import com.eltavine.duckdetector.features.tee.domain.TeeNetworkState
import com.eltavine.duckdetector.features.tee.domain.TeeRkpState
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeReportRevocationTest {
    @Test
    fun `StrongBox only revocation rejects that path without invalidating the main path`() {
        for (kind in RevokedCertificateEvidenceKind.entries) {
            val base = baseArtifacts(
                networkState = TeeNetworkState(mode = TeeNetworkMode.ACTIVE, summary = "fixture"),
                rkp = TeeRkpState(provisioned = true, serverSigned = true),
            )
            val strongBoxCrl = base.crl.copy(revokedCertificates = listOf(RevokedCertificate("2", "fixture", kind)))
            val artifacts = base.copy(
                crl = strongBoxCrl,
                mainCrl = base.crl,
                strongBox = StrongBoxBehaviorResult(
                    requested = true, advertised = true, available = true,
                    attestationTier = TeeTier.STRONGBOX, keyInfoLevel = "StrongBox", detail = "fixture",
                    chainValidation = base.chainValidation,
                    crl = strongBoxCrl,
                ),
            )
            val report = TeeReportReducer().reduce(artifacts)
            val hard = kind == RevokedCertificateEvidenceKind.STANDARD_REVOCATION
            val trust = report.sections.single { it.title == "Trust" }.items
            assertEquals(if (hard) TeeVerdict.TAMPERED else TeeVerdict.SUSPICIOUS, report.verdict)
            assertEquals(if (hard) 28 else 8, report.tamperScore)
            assertEquals(TeeSignalLevel.PASS, trust.single { it.title == "Main certificate chain" }.level)
            assertEquals(if (hard) TeeSignalLevel.FAIL else TeeSignalLevel.PASS,
                trust.single { it.title == "StrongBox certificate chain" }.level)
            assertTrue(mainCertificatePathVerified(artifacts))
            assertEquals(!hard, certificatePathsVerified(artifacts))
            assertTrue(report.trustSummary.contains("StrongBox chain ${if (hard) "invalid" else "verified"}"))
            assertEquals(TeeSignalLevel.PASS, trust.single { it.title == "RKP" }.level)
        }
    }

    @Test
    fun `shared revoked issuer rejects both paths with one revocation indicator`() {
        val base = baseArtifacts(crlRevokedCertificates = listOf(RevokedCertificate("3", "fixture")))
        val report = TeeReportReducer().reduce(base.copy(
            strongBox = StrongBoxBehaviorResult(
                requested = true, advertised = true, available = true,
                attestationTier = TeeTier.STRONGBOX, keyInfoLevel = "StrongBox", detail = "fixture",
                chainValidation = base.chainValidation,
                crl = base.crl,
            ),
        ))
        assertEquals(TeeVerdict.TAMPERED, report.verdict)
        assertEquals(28, report.tamperScore)
        val trust = report.sections.single { it.title == "Trust" }.items
        for (title in listOf("Main certificate chain", "StrongBox certificate chain")) {
            val row = trust.single { it.title == title }
            assertEquals(TeeSignalLevel.FAIL, row.level)
            assertTrue(row.body.contains("rejected by known revocation data"))
            assertTrue(row.body.contains("CRL: 1 revoked"))
            assertEquals("Certificate Path: ${title.removeSuffix(" certificate chain")}\n\n${row.body}", row.hiddenCopyText)
        }
    }
}
