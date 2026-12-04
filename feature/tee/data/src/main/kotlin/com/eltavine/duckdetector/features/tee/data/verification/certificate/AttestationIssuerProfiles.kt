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

    private data class Catalog(
        val profiles: List<AttestationIssuerProfile>,
        val observations: Set<Pair<String, String>>,
    )

    val known: List<AttestationIssuerProfile> get() = catalog.profiles
    val observations: Set<Pair<String, String>> get() = catalog.observations

    private val catalog: Catalog by lazy {
        val json = checkNotNull(javaClass.getResourceAsStream("/attestation/issuer-profiles.json"))
            .bufferedReader(Charsets.UTF_8).use { it.readText() }
        parseCatalog(json)
    }

    internal fun parse(json: String): List<AttestationIssuerProfile> = parseCatalog(json).profiles

    private fun parseCatalog(json: String): Catalog {
        val data = JSONObject(json)
        require(data.getInt("schemaVersion") == 1)
        val issuers = data.getJSONArray("issuers")
        val seen = mutableSetOf<Pair<String, String>>()
        val observations = mutableSetOf<Pair<String, String>>()
        val profiles = buildList {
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
                } else if (entry.optString("roleEvidenceStatus") == "OBSERVATION_ONLY") {
                    observations.add(root to issuer)
                }
            }
            require(isNotEmpty())
        }
        return Catalog(profiles, observations.toSet())
    }
}
