package com.eltavine.duckdetector.features.tee.data.verification.certificate

enum class AttestationIssuerKind { FACTORY, RKP }

internal data class AttestationIssuerProfile(
    val rootSpkiSha256: String,
    val issuerSpkiSha256: String,
    val kind: AttestationIssuerKind,
)

/** Issuance roles only: these keys never add trust anchors or exempt revocation/validity checks. */
internal object AttestationIssuerProfiles {
    // Role order follows android/keyattestation d23d7f5, KeyAttestationCertPathValidator.getStep.
    // Public DER evidence, not filenames/DeviceID: supplied factory issuer certificate SHA-256s
    // 6a3cc1b4e34dd2f3, 672d9c06b9efbef9, 31de976a3d4ba346, 307d8ced20c2c674;
    // official testdata/blueline/sdk28/{SB_RSA_NONE,TEE_RSA_NONE}.pem provide the last two.
    private val factoryIssuers = listOf(
        "d10dc5e9a0b4a668cfe05d621d774b3860f0bcd25c501ad8cfb801205420073b",
        "337dcde0b1bb39ed9791bf0905380c22083377b37b0f2ca0795f572f19d22f3b",
        "fa2fefad8cf599a6e4d6f27448eff50ffbfc8d965378e09ae9a0e37923dd1330",
        "8acaea97112e8e136cf3289a605a5df89e8f3e47e29a9bf1fdd63a4be857c9ce",
        "a78c343609e06857942377fa8b05164c65139dcf391a81588de7bb6a3bd3bd94",
        "46e8e34e3081eb43e1a419eecdfd9f1e7635fc4692818092fdd5a448cbeb6afe",
        // Official testdata/sony-xperia10-iii/sdk33/TEE_EC.pem at d23d7f5.
        "b2594c4fe0eccdc5e91f9f69fe6ecff22b651a4071ccb866928dddeb3af15119",
    )
    // Supplied RKP intermediate DER hashes 187521be8eec9979, 0177a95ec9370b17, b8b0741e7a5ad98c;
    // 0177a95ec9370b17 also occurs in official testdata/tegu/sdk36/*_EC_2026_ROOT.pem.
    private val rkpIssuers = listOf(
        "26e378ef4bab0719ce6a8c3d23c9a27da4b6b60fd50af60ef001bd2b56936f03",
        "a09d44236bed43f43c79f1d5ee5463ccb6f178bc03adb287fa46a9dc9b46d114",
        "bddcd23337d7f2e2dd567ac9040aaafc0db097d4c597c2ad2b8a7691bd0ca4aa",
    )

    // shortcut: issuance roles cover these evidenced prefixes; add authenticated profiles and
    // normal-chain fixtures when another issuer is supported; unrecognized chains are not verified.
    val known: List<AttestationIssuerProfile> = factoryIssuers.map {
        AttestationIssuerProfile("feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae", it, AttestationIssuerKind.FACTORY)
    } + rkpIssuers.map {
        AttestationIssuerProfile("3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec", it, AttestationIssuerKind.RKP)
    } + AttestationIssuerProfile(
        // Official testdata/caiman/sdk36/TEE_EC_RKP.pem at d23d7f5: legacy-root Droid CA2.
        "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
        "0b00ad49ac69ab38a7597fb9e74b62ca5feb030c215e060b1b79a37d919a3663",
        AttestationIssuerKind.RKP,
    )
}
