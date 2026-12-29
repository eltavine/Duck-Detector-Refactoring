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

package com.eltavine.duckdetector.features.selinux.presentation.typed

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAppZygoteTimingVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAvcLookupCollection
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAvcLookupProfile
import com.eltavine.duckdetector.features.selinux.domain.SelinuxContextValidityVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxIsolatedBoundaryVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyRule
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyRuleSet
import com.eltavine.duckdetector.features.selinux.domain.SelinuxProcAttrCurrentVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxRuleVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxSidtabVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxStatusAbiRequest
import com.eltavine.duckdetector.features.selinux.domain.SelinuxStatusAbiVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxTiocstiBoundaryVerdict
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.copyKey
import com.eltavine.duckdetector.features.selinux.presentation.copy.SelinuxUiCopyKey

private fun uiKeyMessage(key: SelinuxCopyKey): UiText = UiText.Message(SelinuxUiCopyKey(key))

fun SelinuxOracle.copyLabel(): UiText = uiKeyMessage(
    when (this) {
        SelinuxOracle.CONTEXT_VALIDITY -> SelinuxCommonCopyKey.ORACLE_CONTEXT_VALIDITY
        SelinuxOracle.KSU_CONTEXT_TIMING -> SelinuxCommonCopyKey.ORACLE_KSU_CONTEXT_TIMING
        SelinuxOracle.XXKSU_FD_REUSE -> SelinuxCommonCopyKey.ORACLE_XXKSU_FD_REUSE
        SelinuxOracle.XXKSU_ACCESS_TAIL -> SelinuxCommonCopyKey.ORACLE_XXKSU_ACCESS_TAIL
        SelinuxOracle.XXKSU_CONTEXT_NUL -> SelinuxCommonCopyKey.ORACLE_XXKSU_CONTEXT_NUL
        SelinuxOracle.KSU_PROC_ATTR_TIMING -> SelinuxCommonCopyKey.ORACLE_KSU_PROC_ATTR_TIMING
        SelinuxOracle.SOCKET_CONTEXT -> SelinuxCommonCopyKey.ORACLE_SOCKET_CONTEXT
        SelinuxOracle.PROC_ATTR_CURRENT_WRITE -> SelinuxCommonCopyKey.ORACLE_PROC_ATTR_CURRENT_WRITE
        SelinuxOracle.POLICYLOAD_SEQNO -> SelinuxCommonCopyKey.ORACLE_POLICYLOAD_SEQNO
        SelinuxOracle.DIRTY_SEPOLICY_RAW -> SelinuxCommonCopyKey.ORACLE_DIRTY_SEPOLICY_RAW
        SelinuxOracle.SIDTAB_CONSISTENCY -> SelinuxCommonCopyKey.ORACLE_SIDTAB_CONSISTENCY
        SelinuxOracle.ATTR_CURRENT_TIMING -> SelinuxCommonCopyKey.ORACLE_ATTR_CURRENT_TIMING
        SelinuxOracle.APP_ZYGOTE_AVC_LOOKUPS -> SelinuxCommonCopyKey.ORACLE_APP_ZYGOTE_AVC_LOOKUPS
        SelinuxOracle.STATUS_MMAP_ABI -> SelinuxCommonCopyKey.ORACLE_STATUS_MMAP_ABI
        SelinuxOracle.APP_ZYGOTE_ATTR_TIMING -> SelinuxCommonCopyKey.ORACLE_APP_ZYGOTE_ATTR_TIMING
        SelinuxOracle.APP_ZYGOTE_MOUNT -> SelinuxCommonCopyKey.ORACLE_APP_ZYGOTE_MOUNT
        SelinuxOracle.TIOCSTI_BOUNDARY -> SelinuxCommonCopyKey.ORACLE_TIOCSTI_BOUNDARY
        SelinuxOracle.ISOLATED_APP_DATA_BOUNDARY -> SelinuxCommonCopyKey.ORACLE_ISOLATED_APP_DATA_BOUNDARY
    },
)

fun SelinuxStatusAbiRequest.copyLabel(): UiText = uiKeyMessage(
    when (this) {
        SelinuxStatusAbiRequest.TWO_PAGE_SHARED -> SelinuxCommonCopyKey.ABI_REQUEST_TWO_PAGE_SHARED
        SelinuxStatusAbiRequest.OFFSET_SHARED -> SelinuxCommonCopyKey.ABI_REQUEST_OFFSET_SHARED
        SelinuxStatusAbiRequest.WRITABLE_PRIVATE -> SelinuxCommonCopyKey.ABI_REQUEST_WRITABLE_PRIVATE
        SelinuxStatusAbiRequest.MPROTECT_WRITE -> SelinuxCommonCopyKey.ABI_REQUEST_MPROTECT_WRITE
    },
)

fun SelinuxStatusAbiVerdict.copyLabel(): UiText = uiKeyMessage(
    when (this) {
        SelinuxStatusAbiVerdict.ABI_VIOLATION -> SelinuxCommonCopyKey.ABI_VERDICT_VIOLATION
        SelinuxStatusAbiVerdict.NO_VIOLATION -> SelinuxCommonCopyKey.ABI_VERDICT_NO_VIOLATION
        SelinuxStatusAbiVerdict.UNAVAILABLE -> SelinuxCommonCopyKey.ABI_VERDICT_UNAVAILABLE
        SelinuxStatusAbiVerdict.INCONCLUSIVE -> SelinuxCommonCopyKey.ABI_VERDICT_INCONCLUSIVE
    },
)

fun SelinuxTiocstiBoundaryVerdict.copyLabel(): UiText = uiKeyMessage(copyKey())

fun SelinuxIsolatedBoundaryVerdict.copyLabel(): UiText = uiKeyMessage(copyKey())

/** `00`, `11` and `01/10` are protocol patterns, not English copy, so they stay literal. */
fun SelinuxContextValidityVerdict.copyLabel(): UiText = when (this) {
    SelinuxContextValidityVerdict.CLEAN,
    SelinuxContextValidityVerdict.KSU_PRESENT,
    SelinuxContextValidityVerdict.AMBIGUOUS,
    -> UiText.Literal(label)
    SelinuxContextValidityVerdict.SELF_TEST_FAILED ->
        uiKeyMessage(SelinuxCommonCopyKey.CONTEXT_VERDICT_SELF_TEST_FAILED)
    SelinuxContextValidityVerdict.UNSUPPORTED ->
        uiKeyMessage(SelinuxCommonCopyKey.CONTEXT_VERDICT_UNSUPPORTED)
}

fun SelinuxProcAttrCurrentVerdict.copyLabel(): UiText = uiKeyMessage(
    when (this) {
        SelinuxProcAttrCurrentVerdict.CONTEXT_RECOGNIZED ->
            SelinuxCommonCopyKey.PROC_ATTR_VERDICT_CONTEXT_RECOGNIZED
        SelinuxProcAttrCurrentVerdict.NOT_RECOGNIZED ->
            SelinuxCommonCopyKey.PROC_ATTR_VERDICT_NOT_RECOGNIZED
        SelinuxProcAttrCurrentVerdict.PERMISSION_LIMITED ->
            SelinuxCommonCopyKey.PROC_ATTR_VERDICT_PERMISSION_LIMITED
        SelinuxProcAttrCurrentVerdict.UNSUPPORTED ->
            SelinuxCommonCopyKey.PROC_ATTR_VERDICT_UNSUPPORTED
        SelinuxProcAttrCurrentVerdict.UNAVAILABLE ->
            SelinuxCommonCopyKey.PROC_ATTR_VERDICT_UNAVAILABLE
        SelinuxProcAttrCurrentVerdict.INCONCLUSIVE ->
            SelinuxCommonCopyKey.PROC_ATTR_VERDICT_INCONCLUSIVE
    },
)

fun SelinuxRuleVerdict.copyLabel(): UiText = uiKeyMessage(
    when (this) {
        SelinuxRuleVerdict.ALLOWED -> SelinuxCommonCopyKey.RULE_VERDICT_ALLOWED
        SelinuxRuleVerdict.DENIED -> SelinuxCommonCopyKey.RULE_VERDICT_DENIED
        SelinuxRuleVerdict.UNAVAILABLE -> SelinuxCommonCopyKey.RULE_VERDICT_UNAVAILABLE
    },
)

/** Localized rule display name; the canonical [SelinuxPolicyRule.method] remains the identity key. */
fun SelinuxPolicyRule.copyDisplayName(canonicalMethod: String): UiText = when (set) {
    SelinuxPolicyRuleSet.DIRTY_SEPOLICY -> UiText.Literal(edge)
    SelinuxPolicyRuleSet.DROIDSPACES -> selMsg(SelinuxCommonCopyKey.RULE_SET_DROIDSPACES_PREFIX, nestedArg(selRaw(edge)))
    SelinuxPolicyRuleSet.MSD -> selMsg(SelinuxCommonCopyKey.RULE_SET_MSD_PREFIX, nestedArg(selRaw(edge)))
    SelinuxPolicyRuleSet.POLICY_OBSERVATION -> UiText.Literal(canonicalMethod)
}

fun SelinuxSidtabVerdict.copyLabel(): UiText = uiKeyMessage(
    when (this) {
        SelinuxSidtabVerdict.NOT_OBSERVED -> SelinuxCommonCopyKey.SIDTAB_VERDICT_NOT_OBSERVED
        SelinuxSidtabVerdict.DISCREPANCY_OBSERVED -> SelinuxCommonCopyKey.SIDTAB_VERDICT_DISCREPANCY_OBSERVED
        SelinuxSidtabVerdict.NOT_COLLECTED -> SelinuxCommonCopyKey.SIDTAB_VERDICT_NOT_COLLECTED
        SelinuxSidtabVerdict.UNSUPPORTED -> SelinuxCommonCopyKey.SIDTAB_VERDICT_UNSUPPORTED
        SelinuxSidtabVerdict.PERMISSION_LIMITED -> SelinuxCommonCopyKey.SIDTAB_VERDICT_PERMISSION_LIMITED
        SelinuxSidtabVerdict.UNAVAILABLE -> SelinuxCommonCopyKey.SIDTAB_VERDICT_UNAVAILABLE
        SelinuxSidtabVerdict.INCONCLUSIVE -> SelinuxCommonCopyKey.SIDTAB_VERDICT_INCONCLUSIVE
    },
)

fun SelinuxAvcLookupProfile.copyLabel(): UiText = uiKeyMessage(
    when (this) {
        SelinuxAvcLookupProfile.ONE_ONE -> SelinuxCommonCopyKey.AVC_PROFILE_ONE_ONE
        SelinuxAvcLookupProfile.ONE_TWO -> SelinuxCommonCopyKey.AVC_PROFILE_ONE_TWO
        SelinuxAvcLookupProfile.TWO_TWO -> SelinuxCommonCopyKey.AVC_PROFILE_TWO_TWO
        SelinuxAvcLookupProfile.UNCLASSIFIED -> SelinuxCommonCopyKey.AVC_PROFILE_UNCLASSIFIED
    },
)

fun SelinuxAvcLookupCollection.copyLabel(): UiText = uiKeyMessage(
    when (this) {
        SelinuxAvcLookupCollection.NOT_COLLECTED -> SelinuxCommonCopyKey.AVC_COLLECTION_NOT_COLLECTED
        SelinuxAvcLookupCollection.COLLECTED -> SelinuxCommonCopyKey.AVC_COLLECTION_COLLECTED
        SelinuxAvcLookupCollection.TIMING_ONLY -> SelinuxCommonCopyKey.AVC_COLLECTION_TIMING_ONLY
        SelinuxAvcLookupCollection.PERMISSION_LIMITED -> SelinuxCommonCopyKey.AVC_COLLECTION_PERMISSION_LIMITED
        SelinuxAvcLookupCollection.UNSUPPORTED -> SelinuxCommonCopyKey.AVC_COLLECTION_UNSUPPORTED
        SelinuxAvcLookupCollection.UNAVAILABLE -> SelinuxCommonCopyKey.AVC_COLLECTION_UNAVAILABLE
        SelinuxAvcLookupCollection.INCONCLUSIVE -> SelinuxCommonCopyKey.AVC_COLLECTION_INCONCLUSIVE
    },
)

fun SelinuxAppZygoteTimingVerdict.copyLabel(): UiText = uiKeyMessage(
    when (this) {
        SelinuxAppZygoteTimingVerdict.POSITIVE -> SelinuxCommonCopyKey.TIMING_VERDICT_POSITIVE
        SelinuxAppZygoteTimingVerdict.NEGATIVE -> SelinuxCommonCopyKey.TIMING_VERDICT_NEGATIVE
        SelinuxAppZygoteTimingVerdict.BASELINE -> SelinuxCommonCopyKey.TIMING_VERDICT_BASELINE
        SelinuxAppZygoteTimingVerdict.INCONCLUSIVE -> SelinuxCommonCopyKey.TIMING_VERDICT_INCONCLUSIVE
        SelinuxAppZygoteTimingVerdict.UNAVAILABLE -> SelinuxCommonCopyKey.TIMING_VERDICT_UNAVAILABLE
    },
)
