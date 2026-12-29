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

package com.eltavine.duckdetector.features.tee.data.soter

import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.TeeSoterAnomaly
import com.eltavine.duckdetector.features.tee.domain.TeeSoterAnomalyKind
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SoterDamageEvaluatorTest {

    private val evaluator = SoterDamageEvaluator()

    @Test
    fun `cleanup failure does not erase signing failure`() {
        val state = evaluator.evaluate(true, true, false, "sign failed", cleanupUnavailable = true)
        assertTrue(state.damaged)
        assertTrue(state.coverageLimited)
    }

    @Test
    fun `service failure skips probe without warning`() {
        val state = evaluator.evaluate(
            serviceReachable = false,
            keyPrepared = false,
            signSessionAvailable = false,
            errorMessage = "skipped",
        )

        assertFalse(state.serviceReachable)
        assertFalse(state.damaged)
        assertTrue(state.summary.contains("soter", ignoreCase = true))
        assertTrue(state.summary.contains("skipped", ignoreCase = true))
    }

    @Test
    fun `key or signing failure becomes damaged`() {
        val state = evaluator.evaluate(
            serviceReachable = true,
            keyPrepared = true,
            signSessionAvailable = false,
            errorMessage = "sign failed",
        )

        assertFalse(state.available)
        assertTrue(state.damaged)
        assertTrue(state.summary.contains("soter", ignoreCase = true))
    }

    @Test
    fun `successful sequence stays available`() {
        val state = evaluator.evaluate(
            serviceReachable = true,
            keyPrepared = true,
            signSessionAvailable = true,
            errorMessage = null,
        )

        assertTrue(state.available)
        assertFalse(state.damaged)
        assertEquals(
            "Soter checks succeeded: Treble service was reachable and ASK/AuthKey/initSigh all succeeded.",
            state.summary,
        )
    }

    @Test
    fun `abnormal environment stays warning without damage`() {
        val state = evaluator.evaluate(
            serviceReachable = false,
            keyPrepared = false,
            signSessionAvailable = false,
            errorMessage = "skipped",
            abnormalEnvironment = true,
        )

        assertFalse(state.available)
        assertFalse(state.damaged)
        assertTrue(state.abnormalEnvironment)
        assertTrue(state.summary.contains("abnormal soter environment", ignoreCase = true))
    }

    @Test
    fun `anomaly keeps available soter available but reports evidence`() {
        val state = evaluator.evaluate(
            serviceReachable = true,
            keyPrepared = true,
            signSessionAvailable = true,
            errorMessage = null,
            anomalies = listOf(relayAnomaly),
        )

        assertTrue(state.available)
        assertFalse(state.damaged)
        assertEquals(listOf(relayAnomaly), state.anomalies)
        assertEquals(
            "Soter ASK/AuthKey/initSigh calls succeeded, but the replies need review: relay cpu_id in ASK.",
            state.summary,
        )
    }

    @Test
    fun `anomaly is appended to a damaged summary`() {
        val state = evaluator.evaluate(
            serviceReachable = true,
            keyPrepared = true,
            signSessionAvailable = false,
            errorMessage = "Soter signing resultCode=7",
            anomalies = listOf(relayAnomaly),
        )

        assertTrue(state.damaged)
        assertEquals("Soter signing resultCode=7. Replies need review: relay cpu_id in ASK.", state.summary)
    }

    @Test
    fun `typed summary selects outcome keys without parsing English`() {
        assertMessage(
            evaluator.evaluate(true, true, true, null),
            TeeIndicatorCopyKey.IND_SOTER_SUCCESS_BODY,
        )
        assertMessage(
            evaluator.evaluate(true, true, true, null, cleanupUnavailable = true),
            TeeIndicatorCopyKey.IND_SOTER_CLEANUP_UNAVAILABLE_BODY,
        )
        assertMessage(
            evaluator.evaluate(true, true, true, null, preparationUnavailable = true),
            TeeIndicatorCopyKey.IND_SOTER_PREP_FAILED_BODY,
        )
        assertMessage(
            evaluator.evaluate(false, false, false, null, abnormalEnvironment = true),
            TeeIndicatorCopyKey.IND_SOTER_ABNORMAL_ENV_BODY,
        )
        assertMessage(
            evaluator.evaluate(false, false, false, null),
            TeeIndicatorCopyKey.IND_SOTER_SERVICE_UNREACHABLE_BODY,
        )
        assertMessage(
            evaluator.evaluate(true, false, false, null),
            TeeIndicatorCopyKey.IND_SOTER_PREP_FAILED_BODY,
        )
        assertMessage(
            evaluator.evaluate(true, true, false, null),
            TeeIndicatorCopyKey.IND_SOTER_SIGN_FAILED_BODY,
        )
    }

    @Test
    fun `typed summary keeps raw errors and anomalies literal`() {
        val error = evaluator.evaluate(true, true, false, "boom")
        val hint = error.summaryCopy as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeIndicatorCopyKey.IND_SOTER_HINT_PREFIX, hint.key)
        assertEquals(listOf(DomainCopyArg.Literal("boom")), hint.args)

        val rawSoterError = evaluator.evaluate(true, true, false, "soter resultCode=7")
        assertEquals(DomainCopyText.Literal("soter resultCode=7"), rawSoterError.summaryCopy)

        val availableAnomaly = evaluator.evaluate(
            true, true, true, null, anomalies = listOf(relayAnomaly),
        )
        val review = availableAnomaly.summaryCopy as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeIndicatorCopyKey.IND_SOTER_REVIEW_AVAILABLE_BODY, review.key)
        assertEquals(listOf(DomainCopyArg.Literal("relay cpu_id in ASK")), review.args)

        val damagedAnomaly = evaluator.evaluate(
            true, true, false, null, anomalies = listOf(relayAnomaly),
        )
        val joined = damagedAnomaly.summaryCopy as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeValueCopyKey.VAL_LIST_SPACE_PAIR, joined.key)
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeIndicatorCopyKey.IND_SOTER_SIGN_FAILED_BODY),
            (joined.args.first() as DomainCopyArg.Nested).text,
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(
                TeeIndicatorCopyKey.IND_SOTER_REVIEW_SUFFIX,
                listOf(DomainCopyArg.Literal("relay cpu_id in ASK")),
            ),
            (joined.args.last() as DomainCopyArg.Nested).text,
        )
    }

    @Test
    fun `typed summary keeps trailing error and review suffixes structured`() {
        val trailing = evaluator.evaluate(
            true, true, true, "cleanup error", cleanupUnavailable = true,
        )
        val outer = trailing.summaryCopy as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeIndicatorCopyKey.IND_SOTER_WITH_ERROR_SUFFIX, outer.key)
        assertEquals(DomainCopyArg.Literal("cleanup error"), outer.args.last())
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeIndicatorCopyKey.IND_SOTER_CLEANUP_UNAVAILABLE_BODY),
            (outer.args.first() as DomainCopyArg.Nested).text,
        )

        val withError = evaluator.evaluate(
            true, true, false, "Soter signing resultCode=7", anomalies = listOf(relayAnomaly),
        )
        val review = withError.summaryCopy as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeIndicatorCopyKey.IND_SOTER_ERROR_REVIEW_SUFFIX, review.key)
        assertEquals(
            listOf(
                DomainCopyArg.Literal("Soter signing resultCode=7"),
                DomainCopyArg.Literal("relay cpu_id in ASK"),
            ),
            review.args,
        )

        val hintReview = evaluator.evaluate(
            true, true, false, "plain error.", anomalies = listOf(relayAnomaly),
        )
        val hint = hintReview.summaryCopy as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeIndicatorCopyKey.IND_SOTER_HINT_REVIEW_SUFFIX, hint.key)
        assertEquals(DomainCopyArg.Literal("plain error"), hint.args.first())
    }

    private fun assertMessage(state: com.eltavine.duckdetector.features.tee.domain.TeeSoterState, key: TeeIndicatorCopyKey) {
        assertEquals(DomainCopyText.Message<TeeCopyKey>(key), state.summaryCopy)
    }

    private val relayAnomaly = TeeSoterAnomaly(
        TeeSoterAnomalyKind.KNOWN_RELAY_CPU_ID,
        TeeSignalLevel.WARN,
        "relay cpu_id in ASK",
    )
}
