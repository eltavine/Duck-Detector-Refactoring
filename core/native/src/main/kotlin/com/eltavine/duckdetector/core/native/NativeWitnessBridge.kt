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

package com.eltavine.duckdetector.core.native

/**
 * Pure-JVM JNI bridge to the process-local native witness ledger, ephemeral HMAC-SHA256
 * claim binding, severity-floor reconciliation, and native seal renderer.
 */
public object NativeWitnessBridge {
    public const val VERIFY_UNAVAILABLE: Int = -1
    public const val VERIFY_MISMATCH: Int = 0
    public const val VERIFY_OK: Int = 1

    public const val RECONCILE_OK: Int = 0
    public const val RECONCILE_DOWNGRADED: Int = 1 shl 0
    public const val RECONCILE_SELF_TEXT_TAMPERED: Int = 1 shl 1
    public const val RECONCILE_UNAVAILABLE: Int = 1 shl 2

    @JvmStatic
    public fun beginEpoch(
        epochId: Long,
        library: NativeLibraryHandle = DuckDetectorNativeLibrary,
    ) {
        if (!library.isLoaded) return
        try {
            nativeBeginEpoch(epochId)
        } catch (_: LinkageError) {
        }
    }

    @JvmStatic
    public fun sessionId(
        library: NativeLibraryHandle = DuckDetectorNativeLibrary,
    ): Long {
        if (!library.isLoaded) return 0L
        return try {
            nativeSessionId()
        } catch (_: LinkageError) {
            0L
        }
    }

    @JvmStatic
    public fun signClaim(
        payload: ByteArray,
        library: NativeLibraryHandle = DuckDetectorNativeLibrary,
    ): ByteArray? {
        if (!library.isLoaded) return null
        return try {
            nativeSignClaim(payload)
        } catch (_: LinkageError) {
            null
        }
    }

    @JvmStatic
    public fun verifyClaim(
        payload: ByteArray,
        tag: ByteArray,
        library: NativeLibraryHandle = DuckDetectorNativeLibrary,
    ): Int {
        if (!library.isLoaded) return VERIFY_UNAVAILABLE
        return try {
            nativeVerifyClaim(payload, tag)
        } catch (_: LinkageError) {
            VERIFY_UNAVAILABLE
        }
    }

    @JvmStatic
    public fun reconcileClaim(
        detectorKey: String,
        epochId: Long,
        claimedPackedVerdict: Int,
        library: NativeLibraryHandle = DuckDetectorNativeLibrary,
    ): Int {
        if (!library.isLoaded) return RECONCILE_UNAVAILABLE
        return try {
            nativeReconcileClaim(detectorKey, epochId, claimedPackedVerdict)
        } catch (_: LinkageError) {
            RECONCILE_UNAVAILABLE
        }
    }

    @JvmStatic
    public fun renderSealPixels(
        epochId: Long,
        stateCode: Int,
        mismatchCount: Int,
        width: Int,
        height: Int,
        library: NativeLibraryHandle = DuckDetectorNativeLibrary,
    ): ByteArray? {
        if (!library.isLoaded) return null
        return try {
            nativeRenderSealPixels(epochId, stateCode, mismatchCount, width, height)
        } catch (_: LinkageError) {
            null
        }
    }

    @JvmStatic
    public fun sealExportEnvelope(
        reportUtf8: ByteArray,
        epochId: Long,
        stateCode: Int,
        mismatchCount: Int,
        library: NativeLibraryHandle = DuckDetectorNativeLibrary,
    ): String? {
        if (!library.isLoaded) return null
        return try {
            nativeSealExportEnvelope(reportUtf8, epochId, stateCode, mismatchCount)
        } catch (_: LinkageError) {
            null
        }
    }

    @JvmStatic
    private external fun nativeBeginEpoch(epochId: Long)

    @JvmStatic
    private external fun nativeSessionId(): Long

    @JvmStatic
    private external fun nativeSignClaim(payload: ByteArray): ByteArray?

    @JvmStatic
    private external fun nativeVerifyClaim(payload: ByteArray, tag: ByteArray): Int

    @JvmStatic
    private external fun nativeReconcileClaim(
        detectorKey: String,
        epochId: Long,
        claimedPackedVerdict: Int,
    ): Int

    @JvmStatic
    private external fun nativeRenderSealPixels(
        epochId: Long,
        stateCode: Int,
        mismatchCount: Int,
        width: Int,
        height: Int,
    ): ByteArray?

    @JvmStatic
    private external fun nativeSealExportEnvelope(
        reportUtf8: ByteArray,
        epochId: Long,
        stateCode: Int,
        mismatchCount: Int,
    ): String?
}
