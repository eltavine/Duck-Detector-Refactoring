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


enum class SelinuxRowsCopyKey : SelinuxCopyKey {
    STATE_MODE,
    STATE_POLICY_ENFORCED,
    STATE_MAC_ACTIVE,
    STATE_FILESYSTEM,
    STATE_DETECTION_PATH,
    STATE_PROCESS_CONTEXT,
    STATE_CLASSES_UNREADABLE_DETAIL,
    POLICY_STRENGTH,
    POLICY_VERSION,
    POLICY_SECURITY_CLASSES,
    POLICY_PROCESS_CONTEXT,
    POLICY_DANGEROUS_TYPES,
    POLICY_PERMISSIVE_DOMAINS,
    POLICY_MISSING_CLASSES_DETAIL,
    AGGREGATE_ALLOWED_COUNT,
    AGGREGATE_DENIED_COUNT,
    AGGREGATE_UNAVAILABLE_COUNT,
    AGGREGATE_ALLOWED_DETAIL,
    AGGREGATE_DENIED_DETAIL,
    AGGREGATE_UNAVAILABLE_DETAIL,
    AUDIT_SURFACE,
    AUDIT_RUNTIME_MARKERS,
    AUDIT_AVC_SIDE_CHANNEL,
    AUDIT_SU_RELATED_AVC,
    AUDIT_RESIDUE_PATHS,
    AUDIT_HIT_COUNT,
    AUDIT_RUNTIME_HITS_DETAIL,
    AUDIT_RUNTIME_CLEAN_DETAIL,
    AUDIT_LOGS_UNREADABLE_DETAIL,
    AUDIT_SIDE_CHANNEL_HITS_DETAIL,
    AUDIT_SIDE_CHANNEL_DIRECT_CLEAN_DETAIL,
    AUDIT_SIDE_CHANNEL_CLEAN_DETAIL,
    AUDIT_SU_ACTOR_HITS_DETAIL,
    AUDIT_SU_ACTOR_CLEAN_DETAIL,
    AUDIT_RESIDUE_HITS_DETAIL,
    AUDIT_RESIDUE_NONE_DETAIL,
    AUDIT_RESIDUE_HIDDEN_DETAIL,
    DEVICE_ANDROID,
    DEVICE_API_LEVEL,
    DEVICE_REQUIRED_SINCE,
    DEVICE_REQUIRED_SINCE_VALUE,
    REFERENCE_PARADOX,
    REFERENCE_ENFORCING,
    REFERENCE_PRODUCTION,
    REFERENCE_APP_ZYGOTE_CONTEXT,
    REFERENCE_APP_ZYGOTE_CARRIER,
    REFERENCE_SEQNO,
    REFERENCE_AUDIT_REWRITE,
    REFERENCE_AVC_LEAK,
    REFERENCE_AVC_FIELDS,
    AUDIT_RESIDUE_READABLE,
}
