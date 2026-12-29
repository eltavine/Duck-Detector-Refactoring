package com.eltavine.duckdetector.features.bootloader.data.repository

import com.eltavine.duckdetector.capability.attestation.data.AttestationSnapshot
import com.eltavine.duckdetector.capability.attestation.data.BootConsistencyResult
import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustResult
import com.eltavine.duckdetector.capability.attestation.data.RootOfTrustSnapshot
import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.capability.systemproperties.domain.MultiSourcePropertyRead
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertyCategory
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import com.eltavine.duckdetector.features.bootloader.data.rules.BootloaderCatalog
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyId
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderEvidenceMode
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BootloaderTypedCopyProducerTest {

    private val root = RootOfTrustSnapshot("1122", true, "Verified", "aabb")

    @Test
    fun `state and trust findings attach detail copies and keep canonical strings`() {
        val trust = CertificateTrustResult(
            trustRoot = TeeTrustRoot.GOOGLE,
            chainLength = 3,
            chainSignatureValid = true,
            rootFingerprint = "cafe",
            googleRootMatched = true,
        )

        val findings = buildStateFindings(
            state = BootloaderState.VERIFIED,
            evidenceMode = BootloaderEvidenceMode.ATTESTATION,
            attestation = snapshot(root),
            trust = trust,
            propertyContext = BootloaderPropertyContext.empty(),
        )

        val lock = findings.single { it.id == "lock_state" }
        assertEquals("Derived from RootOfTrust.deviceLocked in attestation.", lock.detail)
        assertEquals(BootloaderCopyId.DETAIL_LOCK_ROOT, lock.detailSpec?.key)

        val trustFinding = findings.single { it.id == "trust_root" }
        assertEquals("Chain length: 3. Root classification: Google.\nRoot fingerprint: cafe", trustFinding.detail)
        assertEquals(BootloaderCopyId.DETAIL_JOIN_LINE, trustFinding.detailSpec?.key)
    }

    @Test
    fun `unparseable issuer mismatch keeps canonical trust detail without a typed copy`() {
        val trust = CertificateTrustResult(
            trustRoot = TeeTrustRoot.GOOGLE,
            chainLength = 2,
            chainSignatureValid = true,
            issuerMismatches = listOf("unexpected native issuer wording"),
        )

        assertNull(trustRootDetailCopy(trust))
        assertNull(chainDetailCopy(trust))
        val finding = buildStateFindings(
            state = BootloaderState.VERIFIED,
            evidenceMode = BootloaderEvidenceMode.ATTESTATION,
            attestation = snapshot(root),
            trust = trust,
            propertyContext = BootloaderPropertyContext.empty(),
        ).single { it.id == "trust_root" }
        assertTrue(finding.detail.orEmpty().contains("unexpected native issuer wording"))
        assertNull(finding.detailSpec)
    }

    @Test
    fun `attestation detail copies preserve tier and chain text`() {
        val trust = CertificateTrustResult(
            trustRoot = TeeTrustRoot.GOOGLE,
            chainLength = 3,
            chainSignatureValid = true,
            googleRootMatched = true,
        )
        val findings = buildAttestationFindings(snapshot(root), trust)

        val tier = findings.single { it.id == "attestation_tier" }
        assertEquals("Certificate chain length: 3. Challenge matched generated nonce.", tier.detail)
        assertEquals(BootloaderCopyId.DETAIL_JOIN_SPACE, tier.detailSpec?.key)

        val chain = findings.single { it.id == "attestation_chain" }
        assertEquals("Chain signatures valid: true. Google attestation root matched.", chain.detail)
        assertEquals(BootloaderCopyId.DETAIL_JOIN_SPACE, chain.detailSpec?.key)
    }

    @Test
    fun `fixed property badges and details carry typed copies without changing canonical values`() {
        val read = MultiSourcePropertyRead(
            property = BootloaderCatalog.PARTITION_SYSTEM_VERIFIED,
            category = SystemPropertyCategory.VERIFIED_BOOT,
            preferredValue = "1",
            preferredSource = SystemPropertySource.REFLECTION,
            sourceValues = mapOf(SystemPropertySource.REFLECTION to "1"),
        )

        val finding = buildPropertyFindings(
            BootloaderPropertyContext.empty(),
            mapOf(BootloaderCatalog.PARTITION_SYSTEM_VERIFIED to read),
        ).single()

        assertEquals("Enforcing", finding.value)
        assertEquals(BootloaderCopyId.VALUE_PARTITION_ENFORCING, finding.valueSpec?.key)
        assertEquals(
            "Source: Reflection\nPartition values typically map as 1=enforcing, 2=logging, 0=disabled.\nObserved value: 1",
            finding.detail,
        )
        assertEquals(BootloaderCopyId.DETAIL_JOIN_LINE, finding.detailSpec?.key)
    }

    @Test
    fun `raw property values remain literal while their explanatory detail is typed`() {
        val digest = "0123456789abcdef"
        val read = MultiSourcePropertyRead(
            property = BootloaderCatalog.VBMETA_DIGEST,
            category = SystemPropertyCategory.VERIFIED_BOOT,
            preferredValue = digest,
            preferredSource = SystemPropertySource.REFLECTION,
            sourceValues = mapOf(SystemPropertySource.REFLECTION to digest),
        )

        val finding = buildPropertyFindings(
            BootloaderPropertyContext.empty(),
            mapOf(BootloaderCatalog.VBMETA_DIGEST to read),
        ).single()

        assertEquals(digest, finding.value)
        assertNull(finding.valueSpec)
        assertTrue(finding.detail.orEmpty().contains("Observed value: $digest"))
        assertEquals(BootloaderCopyId.DETAIL_JOIN_LINE, finding.detailSpec?.key)
    }

    @Test
    fun `boot consistency details mirror canonical branches through typed copies`() {
        val unavailable = BootConsistencyResult(detail = "Boot consistency check unavailable.")
        assertEquals(
            BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_UNAVAILABLE,
            bootConsistencyDetailCopy(unavailable, snapshot(null)).key,
        )

        val state = BootConsistencyResult(
            runtimePropsAvailable = true,
            runtimeComparisonPerformed = true,
            runtimeVbmetaDigest = "aabb",
        )
        assertEquals(BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_MATCHED, bootConsistencyDetailCopy(state, snapshot(root)).key)
        assertEquals(
            BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_UNAVAILABLE,
            bootConsistencyDetailCopy(state, snapshot(null)).key,
        )
    }

    private fun snapshot(rootOfTrust: RootOfTrustSnapshot?): AttestationSnapshot =
        AttestationSnapshot(
            tier = TeeTier.TEE,
            attestationVersion = 4,
            keymasterVersion = 4,
            attestationTier = TeeTier.TEE,
            keymasterTier = TeeTier.TEE,
            challengeVerified = true,
            challengeSummary = "len=32",
            rootOfTrust = rootOfTrust,
            osVersion = null,
            osPatchLevel = null,
            vendorPatchLevel = null,
            bootPatchLevel = null,
            rawCertificates = emptyList(),
            displayCertificates = emptyList(),
        )
}
