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

package com.eltavine.duckdetector.features.selinux.domain

import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText

enum class SelinuxStage {
    LOADING,
    READY,
    FAILED,
}

enum class SelinuxPolicyWeakness {
    NONE,
    MINOR,
    MODERATE,
    SEVERE,
}

data class SelinuxCheckResult(
    val method: String,
    val status: String,
    /** Typed presentation copy for [status]; canonical [status] stays unchanged for export. */
    val statusCopy: SelinuxText? = null,
    val isSecure: Boolean?,
    val permissionDenied: Boolean,
    val details: String? = null,
    /** Typed presentation copy for [details]; canonical [details] stays unchanged for export. */
    val detailCopy: List<SelinuxText>? = null,
    val dirtyPolicyTrusted: Boolean = false,
    /** The oracle that produced this result, for the ones the report reads beyond their text. */
    val oracle: SelinuxOracle? = null,
    /** The context validity oracle's reading; set only on that oracle's result. */
    val contextValidity: SelinuxContextValidityReading? = null,
    /** The policy rule this result answers; set only on policy rule queries. */
    val policyRule: SelinuxPolicyRule? = null,
    /** Newly added DirtySepolicy 2.2 rule evidence stays Warning; existing rules keep their original severity. */
    val dirtySepolicyWarningOnly: Boolean = false,
    /** Validated DirtySepolicy compatibility/protocol anomaly. Distinct from ordinary Raw findings. */
    val dirtySepolicyDanger: Boolean = false,
    /** The candidates the controlled attr/current writes recognized; set only on that oracle's result. */
    val attrCurrentDetections: List<String> = emptyList(),
    /** The controlled attr/current probe's reading; set only on that oracle's result. */
    val attrCurrentVerdict: SelinuxProcAttrCurrentVerdict? = null,
    /** True when this probe read the enforcing mode directly, from sysfs or getenforce. */
    val readsEnforcing: Boolean = false,
    val sidtab: SelinuxSidtabReading? = null,
    /** The app_zygote AVC lookup experiment's reading; set only on that oracle's result. */
    val avcLookup: SelinuxAvcLookupReading? = null,
    /** The status mmap ABI conformance probe's reading; set only on that oracle's result. */
    val statusAbi: SelinuxStatusAbiReading? = null,
    /** Contexts recognized by the completed, controlled Netlink socket probe. */
    val socketContextDetections: List<String> = emptyList(),
    /** The ordinary-process TIOCSTI boundary probe's reading; set only on that oracle's result. */
    val tiocstiBoundary: SelinuxTiocstiBoundaryReading? = null,
    /** The isolated-domain app-data access probe's reading; set only on that oracle's result. */
    val isolatedBoundary: SelinuxIsolatedBoundaryReading? = null,
) {
    override fun toString(): String = "$method: $status"
}

/** What a policy analysis note says about the loaded policy. */
enum class SelinuxPolicyNoteKind {
    VERSION_MEETS_MINIMUM,
    VERSION_BELOW_MINIMUM,
    VERSION_UNREADABLE,
    CLASSES_COMPLETE,
    CLASSES_MISSING,
    CLASSES_UNREADABLE,
    DANGEROUS_CONTEXT_TYPES,
    CONTEXT_TYPE_NORMAL,
    PERMISSIVE_DOMAINS_FOUND,
    NO_PERMISSIVE_DOMAINS,
}

data class SelinuxPolicyNote(
    val kind: SelinuxPolicyNoteKind,
    val text: String,
    val textCopy: SelinuxText? = null,
)

data class SelinuxPolicyAnalysis(
    val policyVersion: Int?,
    val policyVersionOk: Boolean,
    val classCount: Int,
    val classCountOk: Boolean,
    val foundClasses: List<String>,
    val missingClasses: List<String>,
    val dangerousTypesFound: List<String>,
    val permissiveDomains: List<String>,
    val processContext: String?,
    val contextType: String?,
    val weakness: SelinuxPolicyWeakness,
    val notes: List<SelinuxPolicyNote>,
)

data class SelinuxReport(
    val stage: SelinuxStage,
    val mode: SelinuxMode,
    val resolvedStatusLabel: String,
    val filesystemMounted: Boolean,
    val paradoxDetected: Boolean,
    val methods: List<SelinuxCheckResult>,
    val processContext: String?,
    val contextType: String?,
    val policyAnalysis: SelinuxPolicyAnalysis?,
    val auditIntegrity: SelinuxAuditIntegrityAnalysis?,
    val androidVersion: String,
    val apiLevel: Int,
    val errorMessage: String? = null,
) {
    companion object {
        fun loading(): SelinuxReport {
            return SelinuxReport(
                stage = SelinuxStage.LOADING,
                mode = SelinuxMode.UNKNOWN,
                resolvedStatusLabel = "Scanning",
                filesystemMounted = false,
                paradoxDetected = false,
                methods = emptyList(),
                processContext = null,
                contextType = null,
                policyAnalysis = null,
                auditIntegrity = null,
                androidVersion = "",
                apiLevel = 0,
            )
        }

        fun failed(message: String): SelinuxReport {
            return SelinuxReport(
                stage = SelinuxStage.FAILED,
                mode = SelinuxMode.UNKNOWN,
                resolvedStatusLabel = "Failed",
                filesystemMounted = false,
                paradoxDetected = false,
                methods = emptyList(),
                processContext = null,
                contextType = null,
                policyAnalysis = null,
                auditIntegrity = null,
                androidVersion = "",
                apiLevel = 0,
                errorMessage = message,
            )
        }
    }
}
