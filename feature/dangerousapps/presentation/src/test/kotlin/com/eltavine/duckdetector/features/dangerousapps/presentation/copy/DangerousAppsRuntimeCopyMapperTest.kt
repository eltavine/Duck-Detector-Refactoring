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

package com.eltavine.duckdetector.features.dangerousapps.presentation.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsIssue
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaAppendedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBroadcastCompletionDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCallOutcome
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCallerOutsideRangeDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaInputMethodDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompUidEvidence
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaTargetScopeDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidCorrelationDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidPermissionDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidPermissionEvidence
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidTaskVisibilityPermissionDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidVisibilityDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUnsupportedApiDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcDetailKind
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcReport
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcState
import com.eltavine.duckdetector.features.dangerousapps.domain.thanoxIpcReport
import com.eltavine.duckdetector.features.dangerousapps.presentation.copy.DangerousAppsCopyKey as Key
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DangerousAppsRuntimeCopyMapperTest {
    @Test
    fun `scan issues map to typed copy and keep numeric or raw detail`() {
        val issues = runtimeIssueDetails()
        val expected = listOf(
            Key.ISSUE_SCAN_FAILED,
            Key.ISSUE_VISIBILITY_RESTRICTED,
            Key.ISSUE_LOW_VISIBLE_INVENTORY,
            Key.ISSUE_SHARED_STORAGE_DENIED,
            Key.ISSUE_NATIVE_STAT_UNAVAILABLE,
            Key.ISSUE_INVENTORY_SELF_ABSENT,
            Key.ISSUE_PACKAGE_MANAGER_UNAVAILABLE,
        )
        assertEquals(expected, issues.map { it.copyText().messageKey() })
        assertMessage(issues[2].copyText(), Key.ISSUE_LOW_VISIBLE_INVENTORY, rawArg("7"))
        assertMessage(
            issues[6].copyText(),
            Key.ISSUE_PACKAGE_MANAGER_UNAVAILABLE,
            rawArg("SecurityException: raw detail"),
        )
        issues.forEach { assertTrue(it.english().isNotBlank()) }
    }

    @Test
    fun `thanox detail kinds map to their own keys and raw field remains canonical`() {
        val mapper = DangerousAppsCardCopyMapper()
        ThanoxIpcDetailKind.entries.forEach { kind ->
            val key = Key.valueOf("THANOX_DETAIL_${kind.name}")
            assertMessage(kind.copyText(), key)
            val report = thanoxIpcReport(ThanoxIpcState.INCONCLUSIVE, kind, "vendor.example.IThanoxService")
            assertEquals(kind.english(), report.detail)
            assertEquals(kind, report.detailKind)
            val texts = mapper.map(readyReport(thanox = report)).allTexts()
            assertTrue(texts.any { it is UiText.Message && it.key == key })
            assertFalse(texts.any { it is UiText.Literal && it.value == kind.english() })
        }
    }

    @Test
    fun `every behavior detail variant maps to its expected top-level key`() {
        val expected = listOf(
            Key.HMA_BEHAVIOR_UNSUPPORTED_API,
            Key.HMA_BEHAVIOR_TARGET_SCOPE,
            Key.HMA_BEHAVIOR_APPENDED,
            Key.HMA_PROBE_NATIVE_SECCOMP_UNAVAILABLE,
            Key.HMA_PROBE_UID_TASK_NATIVE_STATUS,
            Key.HMA_PROBE_UID_PERMISSION_VISIBILITY,
            Key.HMA_PROBE_ANDROID17_PERMISSION_DISABLED,
            Key.HMA_PROBE_PERMISSION_SEMANTICS_REQUIRED,
            Key.HMA_PROBE_UID_PERMISSION_UNAVAILABLE,
            Key.HMA_BROADCAST_INITIAL_FAILURE,
            Key.HMA_BROADCAST_COMPLETION,
            Key.HMA_BROADCAST_COMPLETION,
            Key.HMA_BROADCAST_MISMATCH,
            Key.HMA_BROADCAST_MISMATCH,
            Key.HMA_IME_RESTRICTED,
            Key.HMA_IME_VISIBILITY_UNKNOWN,
            Key.HMA_IME_NOT_COLLECTED,
            Key.HMA_IME_COMPARISON_UNAVAILABLE,
            Key.HMA_IME_NO_SELECTION,
            Key.HMA_IME_REGISTRY_NOT_COLLECTED,
            Key.HMA_IME_SELECTED_NOT_REGISTERED,
            Key.HMA_IME_REGISTERED_AND_VISIBLE,
            Key.HMA_IME_QUERY_DENIED,
            Key.HMA_IME_QUERY_INCOMPLETE,
            Key.HMA_IME_QUERY_INCOMPLETE,
            Key.HMA_IME_CHANGED_OR_UNCONFIRMED,
            Key.HMA_IME_RECHECK_NOT_COLLECTED,
            Key.HMA_IME_PACKAGE_NO_LONGER_REGISTERED,
            Key.HMA_IME_REMAINS_REGISTERED_MISSING_PACKAGE,
            Key.HMA_UID_VISIBILITY_DETAIL,
            Key.HMA_UID_VISIBILITY_DETAIL,
            Key.HMA_UID_PERMISSION_DETAIL,
            Key.HMA_UID_PERMISSION_DETAIL,
            Key.HMA_UID_CORRELATION_DETAIL,
            Key.HMA_SECCOMP_NO_SUPPRESSION,
            Key.HMA_SECCOMP_CLAIM_UNVERIFIED,
            Key.HMA_SECCOMP_FOREIGN_LISTENER,
            Key.HMA_SECCOMP_FOREIGN_LISTENER_OLD_KERNEL,
            Key.HMA_SECCOMP_SUPPRESSED_QUERIES,
            Key.HMA_SECCOMP_TRAPPED_QUERY,
            Key.HMA_SECCOMP_TRAPPED_INSTALL,
            Key.HMA_SECCOMP_UNSUPPORTED,
            Key.HMA_SECCOMP_RESTRICTED,
            Key.HMA_SECCOMP_FAILED,
            Key.HMA_SECCOMP_INCOMPLETE,
            Key.HMA_CONTROL_STRICT_MODE_NOT_APPLICABLE,
            Key.HMA_CONTROL_STRICT_MODE_NO_ELIGIBLE,
            Key.HMA_CONTROL_STRICT_MODE_OBSERVED,
            Key.HMA_CONTROL_PACKAGE_REPLIES,
            Key.HMA_CONTROL_PACKAGE_REPLIES,
            Key.HMA_EXCEPTION_CONTROL_OUTCOMES,
            Key.HMA_EXCEPTION_CONTROL_OUTCOMES,
            Key.HMA_EXCEPTION_CONTROL_OUTCOMES,
            Key.HMA_EXCEPTION_CONTROL_OUTCOMES,
            Key.HMA_EXCEPTION_MISMATCH,
            Key.HMA_EXCEPTION_MISMATCH,
            Key.HMA_BEHAVIOR_PACKAGE_CONTROL_BUSY,
            Key.HMA_BEHAVIOR_PACKAGE_CONTROL_DEADLINE,
            Key.HMA_SECCOMP_UNSUPPORTED,
            Key.HMA_SECCOMP_RESTRICTED,
            Key.HMA_SECCOMP_FAILED,
            Key.HMA_SECCOMP_INCOMPLETE,
            Key.HMA_SECCOMP_INCOMPLETE,
            Key.HMA_SECCOMP_INCOMPLETE,
            Key.HMA_SECCOMP_INCOMPLETE,
            Key.HMA_SECCOMP_INCOMPLETE,
            Key.HMA_SECCOMP_INCOMPLETE,
            Key.HMA_SECCOMP_INCOMPLETE,
        )
        assertEquals(expected, runtimeBehaviorDetails().map { it.copyText().messageKey() })
    }

    @Test
    fun `api target and appended details keep raw numbers and nest typed text`() {
        assertMessage(HmaUnsupportedApiDetail(23).copyText(), Key.HMA_BEHAVIOR_UNSUPPORTED_API, rawArg("23"))
        assertMessage(
            HmaTargetScopeDetail(api = 23, evaluated = 1, total = 3).copyText(),
            Key.HMA_BEHAVIOR_TARGET_SCOPE,
            count(1),
            count(3),
            rawArg("23"),
        )
        assertMessage(
            HmaAppendedDetail(HmaCallerOutsideRangeDetail, HmaUidTaskVisibilityPermissionDetail).copyText(),
            Key.HMA_BEHAVIOR_APPENDED,
            nested(message(Key.HMA_PROBE_CALLER_OUTSIDE_RANGE)),
            nested(message(Key.HMA_PROBE_UID_TASK_VISIBILITY_PERMISSION)),
        )
    }

    @Test
    fun `boolean call outcome and list helpers map typed values and raw literals`() {
        assertMessage(localizedBoolean(true), Key.HMA_BOOLEAN_TRUE)
        assertMessage(localizedBoolean(false), Key.HMA_BOOLEAN_FALSE)
        val outcomeKeys = mapOf(
            HmaCallOutcome.SECURITY_EXCEPTION to Key.HMA_CALL_OUTCOME_SECURITY_EXCEPTION,
            HmaCallOutcome.RETURNED to Key.HMA_CALL_OUTCOME_RETURNED,
            HmaCallOutcome.NAME_NOT_FOUND to Key.HMA_CALL_OUTCOME_NAME_NOT_FOUND,
            HmaCallOutcome.FAILED to Key.HMA_CALL_OUTCOME_FAILED,
            HmaCallOutcome.UNAVAILABLE to Key.HMA_CALL_OUTCOME_UNAVAILABLE,
        )
        HmaCallOutcome.entries.forEach { assertMessage(localizedCallOutcome(it), outcomeKeys.getValue(it)) }
        assertMessage(joinLocalizedRaw(emptyList()), Key.HMA_VALUE_NONE)
        assertMessage(
            joinLocalizedRaw(listOf("pkg.a", "pkg.b")),
            Key.LIST_JOIN_TWO,
            nested(UiText.Literal("pkg.a")),
            nested(UiText.Literal("pkg.b")),
        )
        val joined = joinLocalizedUids(listOf(10001, 10002)).flattened()
        assertTrue(joined.any { it is UiText.Literal && it.value == "10001" })
        assertTrue(joined.any { it is UiText.Literal && it.value == "10002" })
    }

    @Test
    fun `broadcast and ime details preserve technical literals and typed outcomes`() {
        val completion = HmaBroadcastCompletionDetail(
            observed = 2, expected = 4, controlled = 3, timeouts = 1, denials = 1, failures = 2,
            budgetExpired = true, failedControls = listOf("controlA", "controlB"), timedOutTargets = 1,
        )
        assertMessage(
            completion.copyText(),
            Key.HMA_BROADCAST_COMPLETION,
            count(2), count(4), count(3), count(1), count(1), count(2),
            nested(message(Key.HMA_BOOLEAN_TRUE)),
            nested(joinLocalizedRaw(listOf("controlA", "controlB"))),
            count(1),
        )
        assertMessage(
            HmaInputMethodDetail.QueryIncomplete(HmaCallOutcome.SECURITY_EXCEPTION).copyText(),
            Key.HMA_IME_QUERY_INCOMPLETE,
            nested(message(Key.HMA_CALL_OUTCOME_SECURITY_EXCEPTION)),
        )
        assertMessage(
            HmaInputMethodDetail.QueryIncomplete(null).copyText(),
            Key.HMA_IME_QUERY_INCOMPLETE,
            nested(message(Key.HMA_VALUE_NOT_COLLECTED)),
        )
        assertMessage(
            HmaInputMethodDetail.RemainsRegisteredMissingPackage("com.example.ime/.Service", "com.example.ime").copyText(),
            Key.HMA_IME_REMAINS_REGISTERED_MISSING_PACKAGE,
            rawArg("com.example.ime/.Service"),
            rawArg("com.example.ime"),
        )
    }

    @Test
    fun `uid and seccomp details keep evidence literals and select branch copy`() {
        val permission = HmaUidPermissionDetail(
            checked = 12,
            firstUid = 10042,
            controlsPassed = false,
            findings = listOf(HmaUidPermissionEvidence(10043, listOf("p1", "p2"))),
            permissions = listOf("p1", "p2"),
            unstableCandidates = 2,
            candidateLimitReached = true,
            failureState = null,
            failureDetail = "raw failure",
        )
        assertMessage(
            permission.copyText(),
            Key.HMA_UID_PERMISSION_DETAIL,
            count(12), rawArg("10042"), nested(message(Key.HMA_BOOLEAN_FALSE)), count(1), count(2),
            nested(message(Key.HMA_BOOLEAN_TRUE)),
            nested(joinLocalizedRaw(listOf("p1", "p2"))),
            nested(
                message(
                    Key.HMA_UID_PERMISSION_FINDING,
                    rawArg("10043"),
                    nested(joinLocalizedRaw(listOf("p1", "p2"))),
                ),
            ),
            nested(message(Key.HMA_VALUE_NONE)),
            rawArg("raw failure"),
        )
        val visibility = HmaUidVisibilityDetail(
            checked = 12, taskUidCount = 3, unassociatedCount = 1, firstUid = 10042,
            callerWasQueried = true, controlsPassed = false, verificationFailed = true,
            verificationLimitReached = false, queryFailureState = HmaCheckState.INCONSISTENT,
            queryFailureDetail = "raw failure",
        )
        assertMessage(
            visibility.copyText(),
            Key.HMA_UID_VISIBILITY_DETAIL,
            count(12), rawArg("3"), rawArg("1"), rawArg("10042"),
            nested(message(Key.HMA_BOOLEAN_TRUE)), nested(message(Key.HMA_BOOLEAN_FALSE)),
            nested(message(Key.HMA_BOOLEAN_TRUE)), nested(message(Key.HMA_BOOLEAN_FALSE)),
            nested(message(Key.HMA_STATE_INCONSISTENT)), rawArg("raw failure"),
        )
        assertMessage(
            HmaUidCorrelationDetail(listOf(10001, 10002)).copyText(),
            Key.HMA_UID_CORRELATION_DETAIL,
            nested(joinLocalizedRaw(listOf("10001", "10002"))),
        )
        val seccomp = runtimeBehaviorDetails().filterIsInstance<HmaSeccompDetail>()
        val unverified = seccomp.first { it.evidence == HmaSeccompUidEvidence.NONE && !it.consistentClaim }
        assertMessage(
            unverified.copyText(),
            Key.HMA_SECCOMP_CLAIM_UNVERIFIED,
            rawArg("2"), rawArg("1"), nested(message(Key.HMA_BOOLEAN_FALSE)), rawArg("6"), rawArg("6"),
        )
        val suppressed = seccomp.first { it.evidence == HmaSeccompUidEvidence.SUPPRESSED_QUERIES }
        assertMessage(
            suppressed.copyText(),
            Key.HMA_SECCOMP_SUPPRESSED_QUERIES,
            rawArg("3"), rawArg("5"), rawArg("10041"), rawArg("10044"), rawArg("6"), rawArg("6"),
        )
        val failed = seccomp.first { it.evidence == HmaSeccompUidEvidence.FAILED }
        assertMessage(
            failed.copyText(),
            Key.HMA_SECCOMP_FAILED,
            rawArg("native detail"), rawArg("6"), rawArg("6"),
        )
    }

    @Test
    fun `card rows use typed details and keep raw fallback for legacy evidence`() {
        val mapper = DangerousAppsCardCopyMapper()
        val typedIssue = DangerousAppsIssue.LowVisibleInventory(7)
        val typedIssueTexts = mapper.map(
            readyReport(issues = listOf(typedIssue.english()), issueDetails = listOf(typedIssue)),
        ).allTexts()
        assertTrue(typedIssueTexts.any { it is UiText.Message && it.key == Key.ISSUE_LOW_VISIBLE_INVENTORY })
        assertFalse(typedIssueTexts.any { it is UiText.Literal && it.value == typedIssue.english() })

        val rawIssues = mapper.map(
            readyReport(issues = listOf("first raw issue", "second raw issue"), issueDetails = listOf(typedIssue)),
        ).allTexts()
        assertTrue(rawIssues.any { it is UiText.Literal && it.value == "first raw issue\nsecond raw issue" })

        val detail = HmaUnsupportedApiDetail(23)
        val typedBehavior = mapper.map(
            readyReport(
                behavior = listOf(
                    check(
                        HmaCheckKind.SECCOMP_UID_FILTER,
                        HmaCheckState.UNSUPPORTED,
                        detail = detail.english(),
                        explanation = detail,
                    ),
                ),
            ),
        ).allTexts()
        assertTrue(typedBehavior.any { it is UiText.Message && it.key == Key.HMA_BEHAVIOR_UNSUPPORTED_API })
        assertFalse(typedBehavior.any { it is UiText.Literal && it.value == detail.english() })

        val rawDetail = "Raw probe explanation stays visible"
        val rawBehavior = mapper.map(
            readyReport(
                behavior = listOf(check(HmaCheckKind.ABSENT_PACKAGE_CONTROL, HmaCheckState.INCONCLUSIVE, rawDetail)),
            ),
        ).allTexts()
        assertTrue(rawBehavior.any { it is UiText.Literal && it.value == rawDetail })

        val kind = ThanoxIpcDetailKind.IPC_DENIED
        val typedThanox = mapper.map(
            readyReport(thanox = thanoxIpcReport(ThanoxIpcState.INCONCLUSIVE, kind, "vendor.iface")),
        ).allTexts()
        assertTrue(typedThanox.any { it is UiText.Message && it.key == Key.THANOX_DETAIL_IPC_DENIED })
        assertFalse(typedThanox.any { it is UiText.Literal && it.value == kind.english() })

        val rawThanox = mapper.map(
            readyReport(thanox = ThanoxIpcReport(ThanoxIpcState.UNAVAILABLE, "vendor.iface", "raw thanox detail")),
        ).allTexts()
        assertTrue(rawThanox.any { it is UiText.Literal && it.value == "raw thanox detail" })
    }
}

private fun UiText.messageKey(): CopyKey = (this as UiText.Message).key
