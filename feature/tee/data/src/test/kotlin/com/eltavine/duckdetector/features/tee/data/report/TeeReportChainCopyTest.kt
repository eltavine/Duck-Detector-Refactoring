/*
 * Copyright 2026 Duck Apps Contributor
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

import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustResult
import com.eltavine.duckdetector.features.tee.data.verification.certificate.SystemAttestationChainResult
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey
import org.junit.Assert.assertEquals
import org.junit.Test

class TeeReportChainCopyTest {

    @Test
    fun `chain diagnostic keeps typed detail and raw fingerprint and counts`() {
        val detail = DomainCopyText.Message<TeeCopyKey>(TeeIndicatorCopyKey.IND_CHAIN_VERIFIED)
        val diagnostic = certificatePathDiagnosticCopy(
            result = result.copy(
                trust = CertificateTrustResult(rootFingerprint = "AA:BB", chainLength = 3),
                detailCopy = detail,
            ),
            revoked = false,
            crl = null,
        ) as DomainCopyText.Message<TeeCopyKey>

        assertEquals(TeeValueCopyKey.VAL_CERT_DIAGNOSTIC, diagnostic.key)
        assertEquals(
            listOf(
                DomainCopyArg.Nested(detail),
                DomainCopyArg.Nested(DomainCopyText.Literal("AA:BB")),
                DomainCopyArg.Nested(DomainCopyText.Literal("CC:DD")),
                DomainCopyArg.Nested(DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_CERT_ISSUER_UNCONFIRMED)),
                DomainCopyArg.Count(3),
                DomainCopyArg.Nested(DomainCopyText.Message<TeeCopyKey>(TeeValueCopyKey.VAL_UNAVAILABLE)),
            ),
            diagnostic.args,
        )
    }

    @Test
    fun `revocation replaces the chain detail while raw legacy detail stays fallback`() {
        val revoked = certificatePathDiagnosticCopy(result, revoked = true, crl = null) as DomainCopyText.Message<TeeCopyKey>
        assertEquals(
            DomainCopyArg.Nested(DomainCopyText.Message<TeeCopyKey>(TeeIndicatorCopyKey.IND_CERT_REVOKED_DETAIL)),
            revoked.args.first(),
        )

        val fallback = certificatePathDiagnosticCopy(
            result.copy(detail = "Raw chain diagnostic.", detailCopy = null),
            revoked = false,
            crl = null,
        ) as DomainCopyText.Message<TeeCopyKey>
        assertEquals(DomainCopyArg.Nested(DomainCopyText.Literal("Raw chain diagnostic.")), fallback.args.first())
    }

    private val result = SystemAttestationChainResult(
        detail = "Canonical chain detail.",
        issuerSpkiSha256 = "CC:DD",
    )
}
