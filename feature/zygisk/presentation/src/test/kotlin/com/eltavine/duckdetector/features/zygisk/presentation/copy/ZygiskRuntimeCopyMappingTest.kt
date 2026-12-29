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

package com.eltavine.duckdetector.features.zygisk.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.zygisk.domain.ProviderPolicyFailure
import com.eltavine.duckdetector.features.zygisk.domain.ProviderRuleState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskFdTrapDetailKind
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskFdTrapSignalMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSemantic
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSummaryKey
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskProviderObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalGroup
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSemantic
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ZygiskRuntimeCopyMappingTest {
    private val english = ZygiskEnglishResources.load()

    private fun UiText.messageKey(): ZygiskCopyKey {
        assertTrue("Expected typed message but was $this", this is UiText.Message)
        return (this as UiText.Message).key as ZygiskCopyKey
    }

    @Test
    fun `provider rule states map to typed copy keys`() {
        val expected = mapOf(
            ProviderRuleState.ALLOWED to ZygiskCopyKey.PROVIDER_RULE_ALLOWED,
            ProviderRuleState.DENIED to ZygiskCopyKey.PROVIDER_RULE_DENIED,
            ProviderRuleState.INVALID_CONTEXT to ZygiskCopyKey.PROVIDER_RULE_INVALID_CONTEXT,
            ProviderRuleState.CONFLICT to ZygiskCopyKey.PROVIDER_RULE_CONFLICT,
            ProviderRuleState.UNAVAILABLE to ZygiskCopyKey.PROVIDER_RULE_UNAVAILABLE,
        )
        ProviderRuleState.entries.forEach { state ->
            assertEquals(expected[state], ruleValueText(state).messageKey())
        }
        assertEquals(ZygiskCopyKey.VALUE_UNKNOWN, ruleValueText(null).messageKey())
        assertEquals(expected.keys.size, ProviderRuleState.entries.size)
    }

    @Test
    fun `boolean flags and policy failures map to typed copy keys`() {
        assertEquals(ZygiskCopyKey.VALUE_YES, flagText(true).messageKey())
        assertEquals(ZygiskCopyKey.VALUE_NO, flagText(false).messageKey())
        val expected = mapOf(
            ProviderPolicyFailure.COLLECTION_FAILED to ZygiskCopyKey.PROVIDER_FAILURE_COLLECTION_FAILED,
            ProviderPolicyFailure.UNVERIFIED_APP_ZYGOTE to ZygiskCopyKey.PROVIDER_FAILURE_UNVERIFIED_APP_ZYGOTE,
            ProviderPolicyFailure.ENFORCEMENT_NOT_VERIFIED to ZygiskCopyKey.PROVIDER_FAILURE_ENFORCEMENT_NOT_VERIFIED,
            ProviderPolicyFailure.POLICY_CONTROLS_FAILED to ZygiskCopyKey.PROVIDER_FAILURE_POLICY_CONTROLS_FAILED,
            ProviderPolicyFailure.RAW_CHECKS_INCOMPLETE to ZygiskCopyKey.PROVIDER_FAILURE_RAW_CHECKS_INCOMPLETE,
            ProviderPolicyFailure.INCONSISTENT_GENERATION to ZygiskCopyKey.PROVIDER_FAILURE_INCONSISTENT_GENERATION,
        )
        ProviderPolicyFailure.entries.forEach { failure ->
            assertEquals(expected[failure], policyFailureText(failure).messageKey())
        }
        assertEquals(expected.keys.size, ProviderPolicyFailure.entries.size)
    }

    @Test
    fun `fd trap detail kinds are exhaustively typed and keep parameterized kinds literal-argument only`() {
        val parameterKeys = setOf(
            ZygiskFdTrapDetailKind.SETUP_FAILED,
            ZygiskFdTrapDetailKind.VERIFY_FSTAT_FAILED,
            ZygiskFdTrapDetailKind.VERIFY_SURVIVED,
        )
        assertEquals(
            UiText.Literal("raw errno text"),
            fdTrapDetailText(ZygiskFdTrapDetailKind.RAW, "ignored", "raw errno text"),
        )
        ZygiskFdTrapDetailKind.entries.forEach { kind ->
            val text = fdTrapDetailText(kind, "raw parameter", "raw evidence")
            if (kind == ZygiskFdTrapDetailKind.RAW) return@forEach
            val message = text as UiText.Message
            assertEquals(ZygiskCopyKey.valueOf("FD_TRAP_DETAIL_${kind.name}"), message.key)
            if (kind in parameterKeys) {
                assertEquals(listOf<TextArg>(TextArg.Literal("raw parameter")), message.args)
            } else {
                assertTrue("$kind must not interpolate", message.args.isEmpty())
            }
        }
    }

    @Test
    fun `fd trap signal mapper localizes typed detail and preserves raw evidence`() {
        val mapper = ZygiskSignalCopyMapper()
        ZygiskFdTrapDetailKind.entries.forEach { kind ->
            val signal = testSignal(
                semantic = ZygiskSignalSemantic.FdTrap(
                    method = ZygiskFdTrapSignalMethod.EBADF,
                    detailKind = kind,
                    detailParameter = "raw parameter",
                ),
                group = ZygiskSignalGroup.FD,
                severity = ZygiskSignalSeverity.DANGER,
                detail = "raw signal detail",
            ).copy(id = "fd", label = "raw label", value = "raw value", detailMonospace = true)
            val rows = mapper.map(testReport(signals = listOf(signal)))
            val row = rows.single()
            assertTrue(row.detailMonospace)
            assertEquals(
                listOf(fdTrapDetailText(kind, "raw parameter", "raw signal detail")),
                row.detail,
            )
            if (kind == ZygiskFdTrapDetailKind.RAW) {
                assertEquals(UiText.Literal("raw signal detail"), row.detail.single())
            } else {
                assertTrue(row.detail.single() is UiText.Message)
            }
        }
    }

    @Test
    fun `fd trap method mapper localizes typed detail and keeps fallback and raw detail`() {
        val mapper = ZygiskMethodCopyMapper()
        ZygiskFdTrapDetailKind.entries.forEach { kind ->
            val result = testMethod(
                ZygiskMethod.CROSS_PROCESS_FD_TRAP,
                ZygiskMethodSemantic.FdTrap(
                    ZygiskMethodSummaryKey.FD_SERVICE_TIMEOUT,
                    "raw fd detail",
                    kind,
                    "raw parameter",
                ),
                detail = "raw method canonical detail",
            )
            val row = mapper.map(testReport(methods = listOf(result))).first()
            val detail = row.detail.single()
            if (kind == ZygiskFdTrapDetailKind.RAW) {
                assertEquals(UiText.Literal("raw fd detail"), detail)
            } else {
                assertEquals(ZygiskCopyKey.valueOf("FD_TRAP_DETAIL_${kind.name}"), detail.messageKey())
            }
        }
        val fallback = mapper.map(
            testReport(
                methods = listOf(
                    testMethod(
                        ZygiskMethod.CROSS_PROCESS_FD_TRAP,
                        ZygiskMethodSemantic.FdTrap(ZygiskMethodSummaryKey.FD_SERVICE_TIMEOUT, null),
                    ),
                ),
            ),
        ).first()
        assertEquals(
            UiText.Message(ZygiskCopyKey.METHOD_DETAIL_FD_TRAP_FALLBACK, emptyList()),
            fallback.detail.last(),
        )
    }

    @Test
    fun `provider detail prefers typed failure and retains raw policy error only when untyped`() {
        val mapper = ZygiskProviderCopyMapper()
        ProviderPolicyFailure.entries.forEach { failure ->
            val lines = mapper.detailLines(
                ZygiskProviderObservation(
                    requested = true,
                    bridgePrefix = true,
                    policyFailure = failure,
                    policyError = "raw policy error",
                ),
            )
            assertEquals(policyFailureText(failure), lines[3])
            assertTrue(lines.none { it == UiText.Literal("raw policy error") })
            val rendered = english.render(lines[3])
            assertTrue("typed failure should render text", rendered.isNotEmpty())
            assertFalse("raw policy text must not leak when typed failure exists", "raw policy error" in rendered)
            val keys = mutableSetOf<ZygiskCopyKey>()
            lines.forEach { collectKeys(it, keys) }
            assertTrue(ZygiskCopyKey.VALUE_YES in keys)
            assertTrue(policyFailureText(failure).messageKey() in keys)
        }
        val rawLines = mapper.detailLines(
            ZygiskProviderObservation(
                requested = true,
                bridgePrefix = false,
                policyError = "raw policy error",
            ),
        )
        assertEquals(UiText.Literal("raw policy error"), rawLines[3])
        val rawKeys = mutableSetOf<ZygiskCopyKey>()
        rawLines.forEach { collectKeys(it, rawKeys) }
        assertTrue(ZygiskCopyKey.VALUE_NO in rawKeys)
        assertTrue(rawKeys.none { it.name.startsWith("PROVIDER_FAILURE_") })
    }
}
