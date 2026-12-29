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

package com.eltavine.duckdetector.features.selinux.domain.copy


enum class SelinuxImpactCopyKey : SelinuxCopyKey {
    LOADING_GATHERING,
    FAILED_FALLBACK,
    ENFORCING_MAC_ACTIVE,
    ENFORCING_VIOLATIONS_BLOCKED,
    ENFORCING_PARADOX_POSITIVE,
    AUDIT_TAMPERED,
    AUDIT_EXPOSED,
    AUDIT_RESIDUE,
    AUDIT_INCONCLUSIVE,
    POLICY_DRIFT,
    POLICY_WEAKENED,
    PERMISSIVE_LOGGED,
    PERMISSIVE_APPS_FAIL,
    DISABLED_MAC,
    DISABLED_CDD,
    UNKNOWN_INCONCLUSIVE,
    SOCKET_ROOT,
    SOCKET_PRIVILEGED,
    SOCKET_CLEAN,
    CONTEXT_KSU_PRESENT,
    CONTEXT_CLEAN,
    CONTEXT_UNSTABLE,
    CONTEXT_UNTRUSTED_ORACLE,
    CONTEXT_SPLIT,
    SEQNO_SPLIT,
    SEQNO_COHERENT,
    ATTR_CURRENT_RECOGNIZED,
    ATTR_CURRENT_NOT_RECOGNIZED,
    ATTR_CURRENT_COVERAGE,
    ATTR_TIMING_ANOMALY,
    XXKSU_FD_REUSE,
    ACCESS_TAIL,
    CONTEXT_NUL,
    APP_ZYGOTE_TIMING,
    AVC_EXTRA_LOOKUP,
    SIDTAB_DISCREPANCY,
    CONTEXT_UNAVAILABLE,
    SEQNO_UNAVAILABLE,
    TRUSTED_RULE_ALLOWED,
    TIOCSTI_BOUNDARY,
    ISOLATED_BOUNDARY,
}
