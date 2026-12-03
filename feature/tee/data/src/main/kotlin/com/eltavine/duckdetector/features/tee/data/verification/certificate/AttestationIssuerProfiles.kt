package com.eltavine.duckdetector.features.tee.data.verification.certificate

import org.json.JSONObject

enum class AttestationIssuerKind { FACTORY, RKP }

internal data class AttestationIssuerProfile(
    val rootSpkiSha256: String,
    val issuerSpkiSha256: String,
    val kind: AttestationIssuerKind,
)

/** Issuance roles only: these keys never add trust anchors or exempt revocation/validity checks. */
internal object AttestationIssuerProfiles {
    private val sha256 = Regex("[0-9a-f]{64}")

    val known: List<AttestationIssuerProfile> by lazy {
        val json = checkNotNull(javaClass.getResourceAsStream("/attestation/issuer-profiles.json"))
            .bufferedReader(Charsets.UTF_8).use { it.readText() }
        parse(json)
    }

    internal fun parse(json: String): List<AttestationIssuerProfile> {
        val data = JSONObject(json)
        require(data.getInt("schemaVersion") == 1)
        val issuers = data.getJSONArray("issuers")
        val seen = mutableSetOf<Pair<String, String>>()
        return buildList {
            for (index in 0 until issuers.length()) {
                val entry = issuers.getJSONObject(index)
                val root = entry.getString("rootSpkiSha256")
                val issuer = entry.getString("issuerSpkiSha256")
                require(sha256.matches(root) && sha256.matches(issuer))
                require(seen.add(root to issuer)) { "Duplicate attestation issuer profile" }
                require(entry.has("kind"))
                // Observed keys without authenticated issuance-role evidence are not profiles.
                if (!entry.isNull("kind")) {
                    add(AttestationIssuerProfile(root, issuer, AttestationIssuerKind.valueOf(entry.getString("kind"))))
                }
            }
            require(isNotEmpty())
        }
    }
}
