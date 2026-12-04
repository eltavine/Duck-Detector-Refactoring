package com.eltavine.duckdetector.features.tee.data.report

import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Locale
import java.util.TimeZone

/** Public certificate observations only; these fields never grant an issuance role. */
internal fun certificateDetails(chain: List<X509Certificate>): String {
    if (chain.isEmpty()) return ""
    val dateFormat = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.ROOT).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }
    fun indices(oid: String): String {
        val matches = chain.indices.filter { chain[it].getExtensionValue(oid) != null }
        return if (matches.isEmpty()) "Absent" else
            "${matches.joinToString()} (root-nearest: ${matches.last()})"
    }
    return buildString {
        append("Certificate indices: zero-based, leaf to root; index 0 is the requested target.\n")
        append("Attestation Extension Index: ${indices("1.3.6.1.4.1.11129.2.1.17")}\n")
        append("Provisioning Extension Index: ${indices("1.3.6.1.4.1.11129.2.1.30")}")
        chain.forEachIndexed { index, certificate ->
            append("\n\nCertificate [$index]\n")
            fun field(name: String, value: () -> String) {
                // One unavailable provider field must not suppress the remaining diagnostics.
                val text = runCatching(value).getOrDefault("Unavailable")
                append("$name: $text\n")
            }
            field("Subject DN") { certificate.subjectX500Principal.name }
            field("Issuer DN") { certificate.issuerX500Principal.name }
            field("Serial Number (hex)") { certificate.serialNumber.toString(16) }
            field("SPKI SHA-256") {
                MessageDigest.getInstance("SHA-256").digest(certificate.publicKey.encoded)
                    .joinToString("") { "%02x".format(it) }
            }
            field("Basic Constraints") {
                when {
                    certificate.getExtensionValue("2.5.29.19") == null -> "Absent"
                    certificate.basicConstraints < 0 -> "CA=false"
                    else -> "CA=true"
                }
            }
            field("Path Length Constraint") {
                when (val length = certificate.basicConstraints) {
                    -1 -> "Not applicable (not a CA)"
                    Int.MAX_VALUE -> "Unbounded"
                    else -> length.toString()
                }
            }
            field("Key Usage") {
                val usage = certificate.keyUsage
                if (usage == null) "Absent" else {
                    val names = listOf("digitalSignature", "nonRepudiation", "keyEncipherment",
                        "dataEncipherment", "keyAgreement", "keyCertSign", "cRLSign",
                        "encipherOnly", "decipherOnly")
                    usage.indices.filter { usage[it] }.joinToString { names.getOrElse(it) { "bit $it" } }
                        .ifEmpty { "None" }
                }
            }
            field("Public Key Algorithm") { certificate.publicKey.algorithm }
            field("Signature Algorithm") { "${certificate.sigAlgName} (${certificate.sigAlgOID})" }
            field("Validity (UTC)") {
                "${dateFormat.format(certificate.notBefore)} to ${dateFormat.format(certificate.notAfter)}"
            }
        }
    }.trimEnd()
}

internal fun certificateChainPem(chain: List<X509Certificate>): String =
    chain.joinToString("\n") { certificate ->
        runCatching {
            val encoded = Base64.getEncoder().encodeToString(certificate.encoded)
                .chunked(64).joinToString("\n")
            "-----BEGIN CERTIFICATE-----\n$encoded\n-----END CERTIFICATE-----"
        }.getOrDefault("Certificate encoding unavailable")
    }
