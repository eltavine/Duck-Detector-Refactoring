package com.eltavine.duckdetector.features.tee.data.report

import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeCertificateDiagnosticsTest {
    private fun chain(name: String): List<X509Certificate> =
        checkNotNull(javaClass.getResourceAsStream("/attestation/$name.pem")).use { stream ->
            CertificateFactory.getInstance("X.509").generateCertificates(stream).map { it as X509Certificate }
        }

    @Test
    fun `public PEM round trips all certificates in original order`() {
        val chain = chain("rkp-2026-root")
        val pem = certificateChainPem(chain)
        val decoded = CertificateFactory.getInstance("X.509")
            .generateCertificates(pem.byteInputStream()).map { it.encoded.toList() }
        assertEquals(chain.map { it.encoded.toList() }, decoded)
        assertFalse(pem.contains("PRIVATE KEY"))
        val details = certificateDetails(chain)
        assertTrue(details.contains("index 0 is the requested target"))
        for ((index, certificate) in chain.withIndex()) {
            assertTrue(details.contains("Certificate [$index]"))
            assertTrue(details.contains("Subject DN: ${certificate.subjectX500Principal.name}"))
            assertTrue(details.contains("Serial Number (hex): ${certificate.serialNumber.toString(16)}"))
        }
        for ((label, oid) in listOf("Attestation" to "1.3.6.1.4.1.11129.2.1.17",
            "Provisioning" to "1.3.6.1.4.1.11129.2.1.30")) {
            val indices = chain.indices.filter { chain[it].getExtensionValue(oid) != null }
            assertTrue(details.contains("$label Extension Index: ${indices.joinToString()} (root-nearest: ${indices.last()})"))
        }
    }

    @Test
    fun `main and strongbox copies contain their own complete public chains`() {
        val base = baseArtifacts()
        val main = chain("factory-sony")
        val strongBox = chain("factory-strongbox")
        val report = TeeReportReducer().reduce(base.copy(
            snapshot = base.snapshot.copy(rawCertificates = main),
            strongBox = base.strongBox.copy(requested = true, rawCertificates = strongBox,
                chainValidation = base.chainValidation, crl = base.crl),
        ))
        val items = report.sections.single { it.title == "Trust" }.items
        for ((label, certificates) in listOf("Main" to main, "StrongBox" to strongBox)) {
            val row = items.single { it.title == "$label certificate chain" }
            assertEquals(com.eltavine.duckdetector.features.tee.domain.TeeEvidenceTopic.CERTIFICATE_PATH, row.topic)
            val copyText = checkNotNull(row.hiddenCopyText)
            assertTrue(copyText.startsWith("Certificate Path: $label\n\n${row.body}\n\n"))
            assertFalse(row.body.contains("Certificate Path:"))
            assertFalse(row.body.contains("Subject DN:"))
            assertFalse(row.body.contains("BEGIN CERTIFICATE"))
            assertTrue(copyText.contains("Issuer profile:"))
            assertTrue(copyText.contains("Root SPKI (SHA-256):"))
            assertTrue(copyText.contains("Issuer SPKI (SHA-256):"))
            assertTrue(copyText.contains(certificateDetails(certificates)))
            assertTrue(copyText.contains("Certificate Chain PEM:\n${certificateChainPem(certificates)}"))
        }
        assertEquals(TeeReportReducer().reduce(base).tamperScore, report.tamperScore)
    }
}
