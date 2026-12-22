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

package com.eltavine.duckdetector.integrity

import com.eltavine.duckdetector.core.native.DuckDetectorNativeLibrary
import com.eltavine.duckdetector.core.native.NativeLibraryHandle
import com.eltavine.duckdetector.core.native.NativeWitnessBridge
import com.eltavine.duckdetector.core.scan.integrity.ConsistencyReport
import com.eltavine.duckdetector.core.scan.integrity.IntegrityCheckOutcome
import com.eltavine.duckdetector.core.scan.integrity.VerdictSealPort
import com.eltavine.duckdetector.core.scan.integrity.isMismatch

/**
 * Application adapter bridging [VerdictSealPort] to [NativeWitnessBridge] without leaking native
 * library dependencies into `:core:scan` or feature modules.
 */
internal class NativeVerdictSealPort(
    private val library: NativeLibraryHandle = DuckDetectorNativeLibrary,
) : VerdictSealPort {

    override val isAvailable: Boolean
        get() = library.isLoaded && NativeWitnessBridge.sessionId(library) != 0L

    override fun beginEpoch(epochId: Long) {
        NativeWitnessBridge.beginEpoch(epochId, library)
    }

    override fun sign(payload: ByteArray): ByteArray? =
        NativeWitnessBridge.signClaim(payload, library)

    override fun verify(payload: ByteArray, tag: ByteArray): Boolean? =
        when (NativeWitnessBridge.verifyClaim(payload, tag, library)) {
            NativeWitnessBridge.VERIFY_OK -> true
            NativeWitnessBridge.VERIFY_MISMATCH -> false
            else -> null
        }

    override fun reconcileNative(
        detectorKey: String,
        epochId: Long,
        claimedPackedVerdict: Int,
    ): Int = NativeWitnessBridge.reconcileClaim(detectorKey, epochId, claimedPackedVerdict, library)

    /**
     * Appends the native HMAC-authenticated `[WITNESS VERIFICATION ENVELOPE]` to [reportUtf8].
     * Returns [reportUtf8] unchanged when the native witness ledger is unavailable.
     */
    fun appendExportEnvelope(
        reportUtf8: ByteArray,
        epochId: Long,
        integrity: ConsistencyReport,
    ): ByteArray {
        val params = sealParamsFor(integrity)
        val envelope = NativeWitnessBridge.sealExportEnvelope(
            reportUtf8 = reportUtf8,
            epochId = epochId,
            stateCode = params.stateCode,
            mismatchCount = params.mismatchCount,
            library = library,
        ) ?: return reportUtf8
        val formatted = ("\n" + envelope.trimEnd('\n') + "\n").toByteArray(Charsets.UTF_8)
        return reportUtf8 + formatted
    }

    internal data class ExportSealParams(
        val stateCode: Int,
        val mismatchCount: Int,
    )

    internal companion object {
        const val SEAL_STATE_OK: Int = 0
        const val SEAL_STATE_WARNING: Int = 1
        const val SEAL_STATE_MISMATCH: Int = 2
        const val SEAL_STATE_UNAVAILABLE: Int = 3

        fun sealParamsFor(
            integrity: ConsistencyReport,
        ): ExportSealParams {
            return when {
                integrity.outcome.isMismatch() -> ExportSealParams(
                    stateCode = SEAL_STATE_MISMATCH,
                    mismatchCount = integrity.flaggedDetectorKeys.size,
                )
                integrity.outcome == IntegrityCheckOutcome.AUDIT_REVIEW -> ExportSealParams(
                    stateCode = SEAL_STATE_WARNING,
                    mismatchCount = 0,
                )
                integrity.outcome == IntegrityCheckOutcome.VERIFIED -> ExportSealParams(
                    stateCode = SEAL_STATE_OK,
                    mismatchCount = 0,
                )
                else -> ExportSealParams(
                    stateCode = SEAL_STATE_UNAVAILABLE,
                    mismatchCount = 0,
                )
            }
        }
    }
}
