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

/**
 * Producer-owned generic labels that presentation may localize.
 *
 * Real ROM brand names stay literal; these enum values cover only synthetic labels emitted by
 * the feature itself (single-property hit, non-catalog package, resource-map injection, symbol
 * trace). A null label on a finding means its canonical romName is raw evidence or a brand.
 */
enum class CustomRomLabel {
    CUSTOM_ROM,
    OTHER_CUSTOM_ROM,
    MODIFIED_SYSTEM,
    NATIVE_SYMBOL_TRACE,
}

/**
 * Typed meaning of fixed English detail text synthesized by a Custom ROM producer.
 *
 * The canonical [CustomRomFinding.detail] stays English for report/export. Presentation uses this
 * variant only for details that are not already raw evidence.
 */
sealed interface CustomRomFindingDetail {
    /** A policy file matched a keyword [hits] times, e.g. [policyFile] "(3 hits)". */
    data class PolicyHits(val policyFile: String, val hits: Int) : CustomRomFindingDetail

    /** framework-res.apk is mapped from [deviceCount] devices with per-device mapping counts. */
    data class ResourceMapInjection(
        val deviceCount: Int,
        val devices: List<ResourceMapDevice>,
    ) : CustomRomFindingDetail
}

data class ResourceMapDevice(
    val deviceId: String,
    val mappingCount: Int,
)

/** Fixed category/summary pairs emitted for native property-integrity or bootloader findings. */
enum class CustomRomModificationKind {
    PROP_AREA,
    PROP_SERIAL,
    PROP_TAIL,
    BOOTLOADER,
}

/**
 * Typed explanation of a modification finding detail. A null detail means the canonical detail
 * is already raw evidence (mode/serial tokens) and stays literal.
 */
sealed interface CustomRomModificationDetail {
    /** [context] contains bytes after the first NUL terminator. */
    data class ResidualPropTail(val context: String) : CustomRomModificationDetail

    /** [context] has [holeCount] holes in its property area; [ranges] keeps up to three ranges. */
    data class PropAreaHoles(
        val context: String,
        val holeCount: Int,
        val ranges: List<PropAreaHoleRange>,
    ) : CustomRomModificationDetail
}

data class PropAreaHoleRange(
    val offsetHex: String,
    val length: Long,
)

data class CustomRomModificationCopy(
    val kind: CustomRomModificationKind,
    val detail: CustomRomModificationDetail? = null,
)
