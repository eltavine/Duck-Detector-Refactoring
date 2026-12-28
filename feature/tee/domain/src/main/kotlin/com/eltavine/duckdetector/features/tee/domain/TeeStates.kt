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

package com.eltavine.duckdetector.features.tee.domain

import com.eltavine.duckdetector.features.tee.domain.copy.TeeText

enum class TeePatchGrade {
    UNKNOWN,
    MATCHED,
    WARNING,
    SUSPICIOUS,
}

enum class TeeNetworkMode {
    INACTIVE,
    CONSENT_REQUIRED,
    ACTIVE,
    SKIPPED,
    ERROR,
}

data class TeeRkpState(
    val provisioned: Boolean = false,
    val serverSigned: Boolean = false,
    val validityDays: Int? = null,
    val validatedEntity: String? = null,
    val provisioningManufacturer: String? = null,
    val certsIssued: Int? = null,
    val attestationExtensionCount: Int = 0,
    val consistencyIssue: String? = null,
    /** Typed explanation of [consistencyIssue]; null for callers that only provide canonical text. */
    val consistencyIssueCopy: TeeText? = null,
    val abuseLevel: TeeSignalLevel = TeeSignalLevel.INFO,
    val abuseSummary: String? = null,
    /** CBOR diagnostic notation for key 5; its approval fields have no documented CTS semantics. */
    val buildMetadata: String? = null,
    val provisioningInfoIssue: String? = null,
    /** Typed explanation of [provisioningInfoIssue]; null for callers that only provide canonical text. */
    val provisioningInfoIssueCopy: TeeText? = null,
    /** Verified Boot state at provisioning time (optional CBOR key 8) */
    val provisioningVerifiedBootState: String? = null,
)

data class TeePatchState(
    val systemPatchLevel: String? = null,
    val teePatchLevel: String? = null,
    val vendorPatchLevel: String? = null,
    val bootPatchLevel: String? = null,
    val grade: TeePatchGrade = TeePatchGrade.UNKNOWN,
    val summary: String = "Patch data unavailable",
)

enum class TeeSoterAnomalyKind {
    D_SOTER_FIXED_SPKI,
    D_SOTER_ZERO_SIGNATURE,
    D_SOTER_ZERO_CPU_ID,

    /** An all-zero signature whose length differs from D-Soter's 256 bytes. */
    ZERO_SIGNATURE,

    /** An all-zero cpu_id whose length differs from D-Soter's 16 characters. */
    ZERO_CPU_ID,
    KNOWN_RELAY_CPU_ID,
    KNOWN_RELAY_SPKI,
    UID_MISMATCH,
    CPU_ID_MISMATCH,
    INVALID_COUNTER,
    SOFTWARE_HAL_TAKEOVER,
}

data class TeeSoterAnomaly(
    val kind: TeeSoterAnomalyKind,
    val level: TeeSignalLevel,
    val detail: String,
)

data class TeeSoterState(
    val serviceReachable: Boolean = false,
    val keyPrepared: Boolean = false,
    val signSessionAvailable: Boolean = false,
    val available: Boolean = false,
    val damaged: Boolean = false,
    val abnormalEnvironment: Boolean = false,
    val anomalies: List<TeeSoterAnomaly> = emptyList(),
    val summary: String = "Soter check skipped",
    val coverageLimited: Boolean = false,
    /** Typed visible summary; null for callers that only provide the canonical summary. */
    val summaryCopy: TeeText? = null,
)

data class TeeNetworkState(
    val mode: TeeNetworkMode = TeeNetworkMode.INACTIVE,
    val summary: String = "Offline-only verification",
    val detail: String? = null,
    val cacheEntries: Int = 0,
    val cacheAgeHours: Long? = null,
    val usedCache: Boolean = false,
    val usingCacheFallback: Boolean = false,
    /** Typed network summary; null for callers that only provide the canonical summary. */
    val summaryCopy: TeeText? = null,
)
