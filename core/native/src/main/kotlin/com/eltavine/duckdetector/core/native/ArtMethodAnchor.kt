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

import com.eltavine.duckdetector.core.evidence.DetectorStatus

/**
 * Native calibration requires four equally spaced methods with matching modifiers
 * except for the native bit. Release builds keep their exact names and signatures.
 */
internal object ArtMethodAnchor {
    @JvmStatic
    fun anchorNormalA(): Int = 1

    @JvmStatic
    fun anchorNormalB(): Int = 2

    @JvmStatic
    external fun anchorNativeA(): Int

    @JvmStatic
    external fun anchorNativeB(): Int
}

/**
 * JNI bridge for running the native Track A (owned external JNI pointers) and Track B
 * (critical Kotlin/Framework ArtMethod integrity) audit.
 */
public object NativeArtMethodIntegrityBridge {
    public const val FLAG_NONE: Int = 0
    public const val FLAG_UNSUPPORTED: Int = 1 shl 0
    public const val FLAG_NATIVE_JNI_REDIRECT: Int = 1 shl 1
    public const val FLAG_UNEXPECTED_NATIVE: Int = 1 shl 2
    public const val FLAG_GENERIC_JNI_TRAMPOLINE: Int = 1 shl 3
    public const val FLAG_HOOK_LIBRARY_TARGET: Int = 1 shl 4
    public const val FLAG_SUSPICIOUS_EXEC_MAPPING: Int = 1 shl 5
    public const val FLAG_WEAK_SIGNAL_COMBO: Int = 1 shl 6
    public const val FLAG_PARTIAL: Int = 1 shl 7
    public const val FLAG_UNAVAILABLE: Int = 1 shl 8
    /** Reserved bit kept for API compatibility; not emitted by the lock-free audit. */
    public const val FLAG_DECLARING_CLASS_MISMATCH: Int = 1 shl 9
    public const val FLAG_CALIBRATION_TAMPERED: Int = 1 shl 10
    public const val FLAG_WRITABLE_EXEC_MAPPING: Int = 1 shl 11
    public const val FLAG_JIT_COMPILER_CONTRADICTION: Int = 1 shl 12

    /** Separate flags for shared/baseline runtime classes and card-specific target classes. */
    public data class ScopedArtAuditFlags(
        public val sharedFlags: Int,
        public val targetFlags: Int,
    )

    @JvmStatic
    public fun auditSelfArtMethods(
        extraCardModelClasses: Array<Class<*>> = emptyArray(),
        library: NativeLibraryHandle = DuckDetectorNativeLibrary,
    ): Int {
        if (!library.isLoaded) return FLAG_UNAVAILABLE
        val defaults = arrayOf<Class<*>>(
            DetectorStatus::class.java,
            NativeArtMethodIntegrityBridge::class.java,
        )
        val targets = distinctClasses(defaults, extraCardModelClasses)
        return try {
            nativeAuditSelfArtMethods(targets)
        } catch (_: LinkageError) {
            FLAG_UNAVAILABLE
        }
    }

    @JvmStatic
    public fun auditSelfArtMethodsScoped(
        cardClasses: Array<Class<*>> = emptyArray(),
        sharedClasses: Array<Class<*>> = emptyArray(),
        library: NativeLibraryHandle = DuckDetectorNativeLibrary,
    ): ScopedArtAuditFlags {
        if (!library.isLoaded) return ScopedArtAuditFlags(FLAG_UNAVAILABLE, FLAG_UNAVAILABLE)
        val defaults = arrayOf<Class<*>>(
            DetectorStatus::class.java,
            NativeArtMethodIntegrityBridge::class.java,
        )
        val effectiveShared = distinctClasses(defaults, sharedClasses)
        val effectiveCards = cardClasses.distinct().toTypedArray()
        return try {
            unpackScopedFlags(nativeAuditSelfArtMethodsScoped(effectiveShared, effectiveCards))
        } catch (_: LinkageError) {
            ScopedArtAuditFlags(FLAG_UNAVAILABLE, FLAG_UNAVAILABLE)
        }
    }

    internal fun unpackScopedFlags(packed: Long): ScopedArtAuditFlags = ScopedArtAuditFlags(
        sharedFlags = (packed and 0xFFFF_FFFFL).toInt(),
        targetFlags = (packed ushr 32).toInt(),
    )

    private fun distinctClasses(first: Array<Class<*>>, second: Array<Class<*>>): Array<Class<*>> =
        buildList(first.size + second.size) {
            for (cls in first) if (cls !in this) add(cls)
            for (cls in second) if (cls !in this) add(cls)
        }.toTypedArray()

    @JvmStatic
    private external fun nativeAuditSelfArtMethods(extraCardModelClasses: Array<Class<*>>): Int

    @JvmStatic
    private external fun nativeAuditSelfArtMethodsScoped(
        sharedClasses: Array<Class<*>>,
        cardClasses: Array<Class<*>>,
    ): Long
}
