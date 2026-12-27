// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.tee.data.verification.keystore

import android.security.keystore.KeyProperties
import com.eltavine.duckdetector.features.tee.data.report.purposeFact
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import org.junit.Assert.assertEquals
import org.junit.Test

class AttestationPurposeProbeTest {
    class Parameter(@JvmField val value: Any)
    class Authorization(@JvmField val keyParameter: Parameter)
    class DifferentUnionMember { fun getInteger() = 7 }
    class Purpose { fun getKeyPurpose() = 7 }

    @Test fun purposeRequiresTheExpectedUnionMember() {
        val client = Keystore2PrivateBinderClient()
        assertEquals(null, client.readPurpose(Authorization(Parameter(DifferentUnionMember()))))
        assertEquals(7, client.readPurpose(Authorization(Parameter(Purpose()))))
    }

    @Test fun mixedMetadataRequiresADecodedPurposeList() {
        assertEquals(PurposeReadback.UNAVAILABLE, signingKeyPurposeReadback(null))
        assertEquals(PurposeReadback.UNAVAILABLE, signingKeyPurposeReadback(listOf(null, 2, 7)))
        assertEquals(PurposeReadback.UNAVAILABLE, signingKeyPurposeReadback(listOf(7)))
        assertEquals(PurposeReadback.CONSISTENT, signingKeyPurposeReadback(listOf(2, 3)))
        assertEquals(PurposeReadback.MIXED, signingKeyPurposeReadback(listOf(7, 2)))
    }

    @Test(expected = java.util.concurrent.CancellationException::class)
    fun cancellationEscapesInitialization() {
        comparePurposeInitialization(KeyProperties.PURPOSE_ATTEST_KEY) { throw java.util.concurrent.CancellationException() }
    }

    @Test fun controlsAndFrameworkRejectionRemainSeparate() {
        assertEquals(TeeSignalLevel.INFO, purposeFact(PurposeObservation.UNSUPPORTED).level)
        assertEquals(PurposeObservation.CONTROL_FAILED, comparePurposeInitialization(KeyProperties.PURPOSE_ATTEST_KEY) { Initialization.INVALID_PARAMETERS })
        for ((input, expected) in listOf(
            Initialization.INVALID_PARAMETERS to TeeSignalLevel.PASS,
            Initialization.ACCEPTED to TeeSignalLevel.WARN,
            Initialization.FAILED to TeeSignalLevel.INFO,
        )) {
            val masks = mutableListOf<Int>()
            val observation = comparePurposeInitialization(KeyProperties.PURPOSE_ATTEST_KEY) { mask ->
                masks += mask
                if (masks.size == 3) input else Initialization.ACCEPTED
            }
            assertEquals(3, masks.size)
            assertEquals(masks[0] or masks[1], masks[2])
            assertEquals(expected, purposeFact(observation).level)
        }
    }
}
