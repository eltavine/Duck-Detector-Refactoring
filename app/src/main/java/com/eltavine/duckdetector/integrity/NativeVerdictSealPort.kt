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
     * Uses the theme-agnostic base state code (`0..3`) so `seal_short_tag` matches the UI pill.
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

    /**
     * Requests native-rasterized RGBA8888 pixels for the dashboard proof-of-life pill.
     * Encodes [isDarkTheme] in bit `0x100` of `stateCode`; native tag derivation masks `0xFF`,
     * keeping the rendered 8-hex tag identical to [appendExportEnvelope].
     */
    fun renderSealPixels(
        epochId: Long,
        integrity: ConsistencyReport,
        isDarkTheme: Boolean = false,
        width: Int,
        height: Int,
    ): ByteArray? {
        val params = sealParamsFor(integrity, isDarkTheme = isDarkTheme)
        return NativeWitnessBridge.renderSealPixels(
            epochId = epochId,
            stateCode = params.stateCode,
            mismatchCount = params.mismatchCount,
            width = width,
            height = height,
            library = library,
        )
    }

    internal data class SealRenderParams(
        val stateCode: Int,
        val mismatchCount: Int,
    )

    internal companion object {
        // Matches duckdetector::common::kSealState* / kSealThemeDarkBit in witness_seal_render.h.
        const val SEAL_STATE_OK: Int = 0
        const val SEAL_STATE_WARNING: Int = 1
        const val SEAL_STATE_MISMATCH: Int = 2
        const val SEAL_STATE_UNAVAILABLE: Int = 3
        const val SEAL_THEME_DARK_BIT: Int = 0x100

        fun sealParamsFor(
            integrity: ConsistencyReport,
            isDarkTheme: Boolean = false,
        ): SealRenderParams {
            val base = when {
                integrity.outcome.isMismatch() -> SealRenderParams(
                    stateCode = SEAL_STATE_MISMATCH,
                    mismatchCount = integrity.flaggedDetectorKeys.size,
                )
                integrity.outcome == IntegrityCheckOutcome.AUDIT_REVIEW -> SealRenderParams(
                    stateCode = SEAL_STATE_WARNING,
                    mismatchCount = 0,
                )
                integrity.outcome == IntegrityCheckOutcome.VERIFIED -> SealRenderParams(
                    stateCode = SEAL_STATE_OK,
                    mismatchCount = 0,
                )
                else -> SealRenderParams(
                    stateCode = SEAL_STATE_UNAVAILABLE,
                    mismatchCount = 0,
                )
            }
            return if (isDarkTheme) {
                base.copy(stateCode = base.stateCode or SEAL_THEME_DARK_BIT)
            } else {
                base
            }
        }
    }
}
