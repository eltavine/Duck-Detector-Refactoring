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

package com.eltavine.duckdetector.features.tee.data.verification.rkp

import com.eltavine.duckdetector.features.tee.data.report.copyMessage
import com.eltavine.duckdetector.features.tee.data.verification.certificate.AttestationIssuerKind
import com.eltavine.duckdetector.features.tee.data.verification.certificate.SystemAttestationChainResult
import com.eltavine.duckdetector.features.tee.domain.TeeRkpState
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.data.verification.certificate.ChainStructureResult
import com.eltavine.duckdetector.features.tee.data.verification.crl.CrlStatusResult
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey
import java.security.cert.X509Certificate

class RkpExtensionAnalyzer {

    fun analyze(
        chain: List<X509Certificate>,
        validation: SystemAttestationChainResult,
        crl: CrlStatusResult,
    ): TeeRkpState {
        val structure = validation.structure
        val trust = validation.trust
        val rkpIssuerAuthenticated = validation.issuerKind == AttestationIssuerKind.RKP &&
            trust.googleRootMatched && trust.chainSignatureValid && trust.issuerMismatches.isEmpty()
        val extensionCount = structure.attestationExtensionCount
        val provisioningIndex =
            structure.provisioningIndex ?: chain.indices.reversed().firstOrNull {
                chain[it].getExtensionValue(PROVISIONING_INFO_OID) != null
            } ?: -1
        if (provisioningIndex < 0) {
            return TeeRkpState(
                provisioned = rkpIssuerAuthenticated,
                attestationExtensionCount = extensionCount,
                consistencyIssue = structure.consistencyIssueOrNull(),
                consistencyIssueCopy = if (structure.provisioningConsistencyIssue) {
                    copyMessage(TeeIndicatorCopyKey.IND_PROVISIONING_LAYOUT_BODY)
                } else {
                    null
                },
                provisioningInfoIssue = if (rkpIssuerAuthenticated) "The authenticated RKP chain did not provide provisioning metadata." else null,
                provisioningInfoIssueCopy = if (rkpIssuerAuthenticated) {
                    copyMessage(TeeValueCopyKey.VAL_RKP_ISSUE_NO_METADATA)
                } else {
                    null
                },
            )
        }
        if (!trust.googleRootMatched) {
            return TeeRkpState(
                provisioned = rkpIssuerAuthenticated,
                attestationExtensionCount = extensionCount,
                consistencyIssue = "Provisioning info was present, but the chain did not terminate at a Google attestation root.",
                consistencyIssueCopy = copyMessage(TeeValueCopyKey.VAL_RKP_ISSUE_NO_GOOGLE_ROOT),
            )
        }
        if (
            structure.provisioningConsistencyIssue ||
            structure.trustedAttestationIndex == null ||
            provisioningIndex != structure.trustedAttestationIndex + 1
        ) {
            return TeeRkpState(
                attestationExtensionCount = extensionCount,
                consistencyIssue = "Provisioning info was not adjacent to the trusted attestation certificate.",
                consistencyIssueCopy = copyMessage(TeeIndicatorCopyKey.IND_PROVISIONING_LAYOUT_BODY),
                abuseLevel = TeeSignalLevel.WARN,
            )
        }
        // A pinned root alone does not authenticate the intermediate carrying this extension.
        if (!trust.chainSignatureValid) {
            return TeeRkpState(
                attestationExtensionCount = extensionCount,
                consistencyIssue = "Provisioning info was not authenticated because local chain signatures failed.",
                consistencyIssueCopy = copyMessage(TeeValueCopyKey.VAL_RKP_ISSUE_LOCAL_SIGNATURES),
            )
        }
        if (!validation.verified) {
            return TeeRkpState(
                provisioned = rkpIssuerAuthenticated,
                attestationExtensionCount = extensionCount,
                provisioningInfoIssue = "Provisioning information was not authenticated because CA authorization and issuance roles were not verified.",
                provisioningInfoIssueCopy = copyMessage(TeeValueCopyKey.VAL_RKP_ISSUE_CA_ROLES),
            )
        }
        if (!rkpIssuerAuthenticated) {
            return TeeRkpState(
                attestationExtensionCount = extensionCount,
                provisioningInfoIssue = "Provisioning information was present without an authenticated RKP issuance profile.",
                provisioningInfoIssueCopy = copyMessage(TeeValueCopyKey.VAL_RKP_ISSUE_NO_ISSUANCE_PROFILE),
            )
        }
        if (crl.revokedCertificates.isNotEmpty()) {
            return TeeRkpState(
                provisioned = rkpIssuerAuthenticated,
                attestationExtensionCount = extensionCount,
                provisioningInfoIssue = "Provisioning information was not authenticated because this chain matched known revocation data.",
                provisioningInfoIssueCopy = copyMessage(TeeValueCopyKey.VAL_RKP_ISSUE_REVOKED),
            )
        }
        val raw = chain[provisioningIndex].getExtensionValue(PROVISIONING_INFO_OID)
            ?: return TeeRkpState(attestationExtensionCount = extensionCount)
        val info = RkpProvisioningInfoParser().parse(raw)
        return TeeRkpState(
            provisioned = true,
            serverSigned = true,
            validityDays = chain.firstOrNull()?.let { cert ->
                ((cert.notAfter.time - cert.notBefore.time) / 86_400_000L).toInt()
            },
            validatedEntity = info.validatedEntity,
            provisioningManufacturer = info.manufacturer,
            provisioningVerifiedBootState = info.verifiedBootState,
            certsIssued = info.certsIssued,
            buildMetadata = info.buildMetadata,
            provisioningInfoIssue = info.issue,
            provisioningInfoIssueCopy = info.issueCopy,
            attestationExtensionCount = extensionCount,
            abuseLevel = TeeSignalLevel.INFO,
            abuseSummary = info.certsIssued?.let {
                "Provisioning info reported approximately $it short-lived certificates in the last 30 days."
            },
        )
    }

    companion object {
        private const val PROVISIONING_INFO_OID = "1.3.6.1.4.1.11129.2.1.30"
    }
}

private fun ChainStructureResult.consistencyIssueOrNull(): String? {
    return if (provisioningConsistencyIssue) {
        "Provisioning info was not adjacent to the trusted attestation certificate."
    } else {
        null
    }
}
