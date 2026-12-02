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

import android.security.keystore.KeyInfo
import android.security.keystore.StrongBoxUnavailableException
import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.features.tee.data.verification.certificate.ChainStructureAnalyzer
import java.security.InvalidAlgorithmParameterException
import java.security.ProviderException
import java.security.cert.X509Certificate
import org.bouncycastle.asn1.x500.X500Name

/**
 * Classifies a StrongBox key generation attempt by which layer refused it, from what it threw.
 *
 * `checkValidKeySize` and the rest of `AndroidKeyStoreKeyPairGeneratorSpi.initialize` report a
 * parameter set they will not pass on as [InvalidAlgorithmParameterException], before Keystore is
 * called at all. `generateKeyPair` reports a Keystore or KeyMint refusal as a [ProviderException],
 * and `StrongBoxUnavailableException` is one of those. Anything else means the attempt broke down
 * without either layer answering, so it must not be read as a refusal.
 *
 * [failure] is null when the key was created.
 */
internal fun classifyStrongBoxAcceptance(failure: Throwable?): StrongBoxAcceptance {
    return when (failure) {
        null -> StrongBoxAcceptance.ACCEPTED
        is InvalidAlgorithmParameterException -> StrongBoxAcceptance.REFUSED_BY_FRAMEWORK
        is ProviderException -> StrongBoxAcceptance.REFUSED_BY_KEYSTORE
        else -> StrongBoxAcceptance.INCONCLUSIVE
    }
}

/**
 * Turns a finished counting loop into an observation, separating "the platform stopped granting
 * handles" from "the probe ran out of attempts".
 */
internal fun describeConcurrentSigningHandles(
    granted: Int,
    ceiling: Int,
    failureDescription: String?,
): ConcurrentSigningHandleObservation {
    if (failureDescription == null) {
        return ConcurrentSigningHandleObservation(
            granted = granted,
            stop = ConcurrentHandleStop.PROBE_CEILING,
            detail = "All $ceiling attempted handles were granted; no ceiling was reached.",
        )
    }
    // The refusal is recorded, not classified further. keystore2 reports an exhausted and unprunable
    // operation database as BACKEND_BUSY while KeyMint reports TOO_MANY_OPERATIONS, and how each
    // surfaces through the JCA layer has not been verified per Android version, so naming a cause
    // here would exceed what this probe establishes.
    return ConcurrentSigningHandleObservation(
        granted = granted,
        stop = ConcurrentHandleStop.REFUSED,
        detail = "Refused after $granted handles: $failureDescription",
    )
}

internal fun assessStrongBoxAttestation(
    available: Boolean,
    attestationTier: TeeTier,
): StrongBoxAttestationAssessment {
    return when {
        available && attestationTier == TeeTier.UNKNOWN -> StrongBoxAttestationAssessment(
            warning = "StrongBox key generation succeeded, but dedicated attestation did not expose a tier.",
        )

        available && attestationTier != TeeTier.STRONGBOX -> StrongBoxAttestationAssessment(
            hardFailure = "StrongBox key generation succeeded, but attestation tier came back as $attestationTier.",
        )

        !available && attestationTier == TeeTier.STRONGBOX -> StrongBoxAttestationAssessment(
            hardFailure = "Attestation claimed StrongBox, but local KeyInfo could not confirm a StrongBox key.",
        )

        else -> StrongBoxAttestationAssessment()
    }
}

internal data class StrongBoxAttestationAssessment(
    val hardFailure: String? = null,
    val warning: String? = null,
)

/**
 * Checks StrongBox subject consistency and constraints in the dedicated leaf-to-root chain.
 *
 * The final certificate is treated as the trust anchor, not as part of the certification path.
 * RFC 5280 pathLenConstraint counts non-self-issued intermediate CA certificates: neither the
 * target certificate (even an attestation key with cA=true) nor self-issued rollover certificates
 * consume the budget. A Subject name is not a hardware identity or an issuance constraint.
 */
internal fun assessStrongBoxCertificateChain(
    chain: List<X509Certificate>,
): StrongBoxAttestationAssessment {
    if (chain.size < 2) {
        return StrongBoxAttestationAssessment(
            warning = "StrongBox attestation certificate chain was unavailable or incomplete, so its issuance constraints could not be checked.",
        )
    }

    val failures = mutableListOf<String>()
    // CTS checks the whole intermediate Subject, not only its organization. Keep this independent
    // of issuance constraints: a structurally valid TEE issuer chain is not a StrongBox chain.
    val intermediateSubjects = chain.drop(1).dropLast(1).map {
        it.subjectX500Principal.encoded
    }
    if (!hasStrongBoxIntermediateSubjectMarker(intermediateSubjects)) {
        failures += "StrongBox attestation chain had no intermediate certificate subject containing StrongBox."
    }
    var nonSelfIssuedCaBelow = 0
    for (index in 1 until chain.lastIndex) {
        val certificate = chain[index]
        val pathLength = certificate.basicConstraints
        if (pathLength < 0) {
            failures += "StrongBox chain certificate ${index + 1} signed a certificate without CA BasicConstraints."
        } else if (nonSelfIssuedCaBelow > pathLength) {
            failures += "StrongBox chain certificate ${index + 1} allowed pathLenConstraint=$pathLength, but had $nonSelfIssuedCaBelow non-self-issued intermediate CA certificates below it."
        }
        val keyUsage = certificate.keyUsage
        if (keyUsage != null && keyUsage.getOrNull(5) != true) {
            failures += "StrongBox chain certificate ${index + 1} signed a certificate without keyCertSign permission."
        }
        if (pathLength >= 0 && certificate.subjectX500Principal != certificate.issuerX500Principal) {
            nonSelfIssuedCaBelow++
        }
    }

    val structure = ChainStructureAnalyzer().inspect(chain)
    if (
        structure.provisioningIndex != null &&
        (structure.trustedAttestationIndex == null || structure.provisioningConsistencyIssue)
    ) {
        failures += "StrongBox provisioning info was not adjacent to the root-nearest attestation certificate."
    }

    return StrongBoxAttestationAssessment(
        hardFailure = failures.takeIf { it.isNotEmpty() }?.joinToString(" "),
    )
}

internal fun hasStrongBoxIntermediateSubjectMarker(subjects: List<ByteArray>): Boolean =
    subjects.any { encodedSubject ->
        runCatching {
            X500Name.getInstance(encodedSubject).toString().contains("STRONGBOX", ignoreCase = true)
        }.getOrDefault(false)
    }
