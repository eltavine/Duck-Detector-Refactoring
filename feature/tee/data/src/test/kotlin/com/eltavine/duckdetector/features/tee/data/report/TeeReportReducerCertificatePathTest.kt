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

import com.eltavine.duckdetector.features.tee.data.verification.certificate.AttestationIssuerKind
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeReportReducerCertificatePathTest {

    private val reducer = TeeReportReducer()

    @Test
    fun `unverifiable chains raise a policy failure`() {
        val base = baseArtifacts()
        for ((verified, verdict, score) in listOf(
            Triple(true, TeeVerdict.CONSISTENT, 0),
            Triple(false, TeeVerdict.TAMPERED, 28),
        )) {
            val report = reducer.reduce(base.copy(chainValidation = base.chainValidation.copy(verified = verified)))
            assertEquals(verdict, report.verdict)
            assertEquals(score, report.tamperScore)
        }
    }

    @Test
    fun `unsupported issuer is informational not authorization or tamper proof`() {
        val base = baseArtifacts()
        val root = "b".repeat(64)
        val issuer = "a".repeat(64)
        val unknown = base.chainValidation.copy(verified = false, unsupportedIssuer = true,
            trust = base.chainValidation.trust.copy(rootFingerprint = root),
            issuerSpkiSha256 = issuer, detail = "Issuer profile unavailable.")
        for (artifacts in listOf(
            base.copy(chainValidation = unknown),
            base.copy(strongBox = base.strongBox.copy(requested = true, chainValidation = unknown)),
        )) {
            val report = reducer.reduce(artifacts)
            assertEquals(TeeVerdict.CONSISTENT, report.verdict)
            assertEquals(0, report.tamperScore)
            assertEquals(TeeSignalLevel.INFO, report.localTrustChainLevel)
            val trustItems = report.sections.single { it.title == "Trust" }.items
            val label = if (artifacts.strongBox.requested) "StrongBox" else "Main"
            val row = trustItems.single { it.title == "$label certificate chain" }
            assertEquals(TeeSignalLevel.INFO, row.level)
            assertTrue(row.body.contains("Issuer profile unavailable."))
            assertTrue(row.body.contains("Root SPKI (SHA-256):\n$root"))
            assertTrue(row.body.contains("Issuer SPKI (SHA-256):\n$issuer"))
            assertTrue(row.body.contains("Issuer profile: Unconfirmed"))
            assertEquals("Certificate Path: $label\n\n${row.body}", row.hiddenCopyText)
            assertTrue(trustItems.none { it.title.endsWith("issuer SPKI") })
        }
    }

    @Test
    fun `verified main and strongbox paths show their own issuer diagnostics without changing verdict`() {
        val base = baseArtifacts()
        val main = base.chainValidation.copy(
            trust = base.chainValidation.trust.copy(rootFingerprint = "a".repeat(64)),
            issuerSpkiSha256 = "b".repeat(64),
            issuerKind = AttestationIssuerKind.RKP,
        )
        val strongBox = base.chainValidation.copy(
            trust = base.chainValidation.trust.copy(rootFingerprint = "c".repeat(64)),
            issuerSpkiSha256 = "d".repeat(64),
            issuerKind = AttestationIssuerKind.FACTORY,
        )
        val artifacts = base.copy(chainValidation = main,
            strongBox = base.strongBox.copy(requested = true, chainValidation = strongBox, crl = base.crl))
        val report = reducer.reduce(artifacts)
        assertEquals(TeeVerdict.CONSISTENT, report.verdict)
        assertEquals(0, report.tamperScore)
        val trustItems = report.sections.single { it.title == "Trust" }.items
        for ((label, result) in listOf("Main" to main, "StrongBox" to strongBox)) {
            val row = trustItems.single { it.title == "$label certificate chain" }
            assertEquals(TeeSignalLevel.PASS, row.level)
            assertTrue(row.body.contains("Root SPKI (SHA-256):\n${result.trust.rootFingerprint}"))
            assertTrue(row.body.contains("Issuer SPKI (SHA-256):\n${result.issuerSpkiSha256}"))
            assertTrue(row.body.contains("Issuer profile: ${result.issuerKind?.name}"))
            assertEquals("Certificate Path: $label\n\n${row.body}", row.hiddenCopyText)
        }
    }
}
