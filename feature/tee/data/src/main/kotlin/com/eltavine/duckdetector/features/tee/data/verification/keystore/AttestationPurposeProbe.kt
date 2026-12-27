// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.tee.data.verification.keystore

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.InvalidAlgorithmParameterException
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import kotlin.coroutines.cancellation.CancellationException

enum class PurposeObservation(val description: String) {
    UNSUPPORTED("The attestation purpose requires Android 12 or later."),
    CONTROL_FAILED("An individual purpose could not be initialized. Mixed purposes were not evaluated."),
    REJECTED("AndroidKeyStore rejected SIGN with ATTEST_KEY during initialization. No hardware verdict."),
    ACCEPTED("AndroidKeyStore initialized SIGN with ATTEST_KEY together after both controls. No key was generated."),
    UNAVAILABLE("The initialization result could not be evaluated."),
}

internal enum class Initialization { ACCEPTED, INVALID_PARAMETERS, FAILED }

internal fun observeAttestationPurpose(): PurposeObservation {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return PurposeObservation.UNSUPPORTED
    return comparePurposeInitialization(KeyProperties.PURPOSE_ATTEST_KEY, ::initializeOnly)
}

internal fun comparePurposeInitialization(
    attest: Int,
    initialize: (Int) -> Initialization,
): PurposeObservation {
    val sign = KeyProperties.PURPOSE_SIGN
    if (initialize(sign) != Initialization.ACCEPTED || initialize(attest) != Initialization.ACCEPTED) {
        return PurposeObservation.CONTROL_FAILED
    }
    return when (initialize(sign or attest)) {
        Initialization.ACCEPTED -> PurposeObservation.ACCEPTED
        Initialization.INVALID_PARAMETERS -> PurposeObservation.REJECTED
        Initialization.FAILED -> PurposeObservation.UNAVAILABLE
    }
}

// AndroidKeyStoreKeyPairGeneratorSpi checks the purpose mask in initialize(), before generateKeyPair().
private fun initializeOnly(mask: Int): Initialization = try {
    val spec = KeyGenParameterSpec.Builder("purpose_${UUID.randomUUID()}", mask)
        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
        .setDigests(KeyProperties.DIGEST_SHA256)
        .build()
    val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
    try {
        generator.initialize(spec)
        Initialization.ACCEPTED
    } catch (_: InvalidAlgorithmParameterException) {
        Initialization.INVALID_PARAMETERS
    }
} catch (e: Exception) {
    if (e is CancellationException) throw e
    Initialization.FAILED
}
