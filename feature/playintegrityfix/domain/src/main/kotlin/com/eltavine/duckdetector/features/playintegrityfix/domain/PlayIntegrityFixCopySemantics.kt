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

package com.eltavine.duckdetector.features.playintegrityfix.domain

/**
 * Catalogued residue labels, kept separate from their canonical English wording so presentation
 * can localize them without parsing evidence strings.
 */
enum class PlayIntegrityFixSignalLabel {
    GMS_SPOOF,
    GMS_HOOK_TOGGLE,
    HOOK_PROFILE_ID,
    DEVICE_INIT_HOOK,
    PI_PIXEL_PROPS,
    GMS_PIXEL_PROPS,
    GAPPS_PIXEL_PROPS,
    GOOGLE_PIXEL_PROPS,
    SPOOFED_BRAND,
    SPOOFED_MODEL,
    SPOOFED_DEVICE,
    SPOOFED_PRODUCT,
    SPOOFED_MANUFACTURE,
    SPOOFED_MANUFACTURER,
    SPOOFED_ANDROID_RELEASE,
    SPOOFED_SDK_LEVEL,
    SPOOFED_FINGERPRINT,
    SPOOFED_SECURITY_PATCH,
}

/**
 * Semantically typed label of a native runtime-maps trace. Only labels written by the feature's
 * own probe carry one; raw or unrecognized labels keep a null kind and render literally.
 */
enum class PlayIntegrityFixTraceLabel {
    KEYSTORE_ASSOCIATED_PIF,
    PIXEL_PROPS_RUNTIME,
    PIF_RUNTIME,
}

/** The meaning of a signal badge. [RAW] keeps the collected value verbatim. */
enum class PlayIntegrityFixValueKind {
    RAW,
    SET,
    MISMATCH,
    DANGER,
    REVIEW,
}

/** How a property signal detail is composed from typed fields and raw collected values. */
enum class PlayIntegrityFixSignalDetailKind {
    RAW,
    PROPERTY,
    SOURCE_VALUES,
}

/** One non-empty property reading, paired with the layer that returned it. */
data class PlayIntegrityFixSourceReading(
    val source: PlayIntegrityFixSource,
    val value: String,
)

/** The seven probe methods, typed so each label, summary, and explanation localizes independently. */
enum class PlayIntegrityFixMethodKind {
    REFLECTION_API,
    GETPROP_SNAPSHOT,
    JVM_FALLBACK,
    NATIVE_LIBC_PROPS,
    NATIVE_MAPS,
    PROPERTY_CATALOG,
    SOURCE_CONSISTENCY,
}
