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

package com.eltavine.duckdetector.features.customrom.domain

/** Identifies which probe a [CustomRomMethodResult] describes, independent of its display text. */
enum class CustomRomMethodKind {
    PROPERTY_SCAN,
    BUILD_FIELD_SCAN,
    MODIFICATION_SCAN,
    PACKAGE_SCAN,
    SERVICE_SCAN,
    REFLECTION_SCAN,
    MAPS_INJECTION,
    NATIVE_FILES,
    NATIVE_POLICY,
    NATIVE_SYMBOLS,
    NATIVE_LIBRARY,
}

/**
 * Typed meaning of a method row's canonical English summary.
 *
 * Producers set this next to the English [CustomRomMethodResult.summary] so the presentation layer
 * can localize the outcome without parsing display text. A null value means a caller older than
 * this contract did not classify its summary; presentation falls back to rendering that raw text.
 */
sealed interface CustomRomMethodSummary {
    /** Number of findings reported by a scan that lists matches (properties, build fields, policy). */
    data class HitCount(val count: Int) : CustomRomMethodSummary

    /** Number of modification signals reported for the property area. */
    data class SignalCount(val count: Int) : CustomRomMethodSummary

    /** Number of packages matched by the package inventory scan. */
    data class PackageCount(val count: Int) : CustomRomMethodSummary

    /** Number of services matched by the service scan. */
    data class ServiceCount(val count: Int) : CustomRomMethodSummary

    /** Number of traces reported by native or resource-map probes. */
    data class TraceCount(val count: Int) : CustomRomMethodSummary

    /** The probe ran and found nothing. */
    data object Clean : CustomRomMethodSummary

    /** The property-area layout was rejected with NativeTest error 810 (overlapping allocations). */
    data object LayoutError : CustomRomMethodSummary

    /** The property area was readable only in part; this is a coverage error, not evidence. */
    data object PartialCoverage : CustomRomMethodSummary

    /** The probe could not run on this build. */
    data object Unavailable : CustomRomMethodSummary

    /** Package visibility was restricted to the caller's own profile. */
    data object Scoped : CustomRomMethodSummary

    /** The reflective constant scan found at least one interesting hidden API field. */
    data object ConstantsFound : CustomRomMethodSummary

    /** The probe is not supported on this platform version. */
    data object Unsupported : CustomRomMethodSummary

    /** The native library loaded successfully. */
    data object Loaded : CustomRomMethodSummary
}
