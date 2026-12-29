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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppCategory
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppCategory.PRIVACY_BYPASS
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppCategory.ROOT_TOOL
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind.PACKAGE_MANAGER
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility.RESTRICTED
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility.UNKNOWN
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistory
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistoryState
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcReport
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcState
import org.junit.Assert.assertEquals
import org.junit.Test
import com.eltavine.duckdetector.features.dangerousapps.presentation.copy.DangerousAppsCopyKey as Key

class DangerousAppsSummaryCopyMapperTest {

    private val mapper = DangerousAppsCardCopyMapper()

    @Test
    fun `clean complete report has no-risk verdict and no-hits summary`() {
        val card = mapper.map(readyReport(behavior = consistent()))
        assertMessage(card.verdict, Key.VERDICT_NO_RISKY)
        assertMessage(card.summary, Key.SUMMARY_NO_HITS)
    }

    @Test
    fun `concealment has highest ready priority for verdict and summary`() {
        val hiddenFinding = finding(target("Hidden", ROOT_TOOL), PACKAGE_MANAGER)
        val card = mapper.map(
            readyReport(
                findings = listOf(hiddenFinding),
                hidden = listOf(hiddenFinding),
                thanox = ThanoxIpcReport(ThanoxIpcState.MATCHED),
                sharedDenied = true,
                lowPm = true,
                visibility = RESTRICTED,
                behavior = listOf(check(HmaCheckKind.UID_TASK_VISIBILITY, HmaCheckState.INCONSISTENT)),
            ),
        )
        assertMessage(card.verdict, Key.VERDICT_CONCEALMENT)
        assertPlural(card.summary, Key.SUMMARY_HIDDEN, 1, count(1))
    }

    @Test
    fun `behavior verdicts distinguish inconsistency timing and experimental uids`() {
        val inconsistent = readyReport(
            behavior = listOf(
                check(HmaCheckKind.UID_TASK_VISIBILITY, HmaCheckState.INCONSISTENT),
                check(HmaCheckKind.BROADCAST_RESULT_COMPLETION, HmaCheckState.TIMING_ANOMALY),
            ),
        )
        val inconsistentCard = mapper.map(inconsistent)
        assertMessage(inconsistentCard.verdict, Key.VERDICT_BEHAVIOR_MISMATCH)
        assertMessage(inconsistentCard.summary, Key.SUMMARY_BEHAVIOR_INCONSISTENT)

        val timing = mapper.map(readyReport(behavior = listOf(check(HmaCheckKind.BROADCAST_RESULT_TO, HmaCheckState.TIMING_ANOMALY))))
        assertMessage(timing.verdict, Key.VERDICT_TIMING_ANOMALY)
        assertMessage(timing.summary, Key.SUMMARY_TIMING_ANOMALY)

        val experimental = mapper.map(readyReport(behavior = listOf(check(HmaCheckKind.UID_PERMISSION_VISIBILITY, HmaCheckState.EXPERIMENTAL_ANOMALY))))
        assertMessage(experimental.verdict, Key.VERDICT_UID_DISCREPANCY)
        assertMessage(experimental.summary, Key.SUMMARY_UID_DISCREPANCY)
    }

    @Test
    fun `input method inconsistency has its own summary while keeping behavior verdict`() {
        val card = mapper.map(
            readyReport(
                behavior = listOf(
                    check(HmaCheckKind.INPUT_METHOD_PACKAGE_VISIBILITY, HmaCheckState.INCONSISTENT),
                    check(HmaCheckKind.UID_TASK_VISIBILITY, HmaCheckState.INCONSISTENT),
                ),
            ),
        )
        assertMessage(card.verdict, Key.VERDICT_BEHAVIOR_MISMATCH)
        assertMessage(card.summary, Key.SUMMARY_INPUT_METHOD_MISMATCH)
    }

    @Test
    fun `catalog match verdict plural and summary count detected findings and categories`() {
        val apps = listOf(
            target("Alpha", ROOT_TOOL, "pkg.alpha"),
            target("Beta", ROOT_TOOL, "pkg.beta"),
            target("Gamma", PRIVACY_BYPASS, "pkg.gamma"),
        )
        val findings = apps.map { finding(it, PACKAGE_MANAGER) }
        val card = mapper.map(readyReport(targets = apps, findings = findings))
        assertPlural(card.verdict, Key.VERDICT_RISKY_PACKAGES, 3, count(3))
        assertPlural(
            card.summary,
            Key.SUMMARY_CATALOG_MATCH,
            3,
            count(3),
            TextArg.Nested(plural(Key.SUMMARY_CATEGORY_COUNT, 2, count(2))),
        )
        assertEquals(2, apps.map { it.category }.distinct().size)
    }

    @Test
    fun `catalog summary with low package manager inventory appends visible count`() {
        val app = target("Alpha", PRIVACY_BYPASS, "pkg.alpha")
        val card = mapper.map(readyReport(targets = listOf(app), findings = listOf(finding(app, PACKAGE_MANAGER)), lowPm = true, visibleCount = 7))
        assertPlural(card.verdict, Key.VERDICT_RISKY_PACKAGES, 1, count(1))
        assertPlural(
            card.summary,
            Key.SUMMARY_CATALOG_MATCH_LOW_PM,
            1,
            count(1),
            TextArg.Nested(plural(Key.SUMMARY_CATEGORY_COUNT, 1, count(1))),
            count(7),
        )
    }

    @Test
    fun `detected findings outrank thanox shared storage and low inventory verdicts`() {
        val app = target("Alpha", ROOT_TOOL)
        val card = mapper.map(
            readyReport(
                findings = listOf(finding(app, PACKAGE_MANAGER)),
                thanox = ThanoxIpcReport(ThanoxIpcState.MATCHED),
                sharedDenied = true,
                lowPm = true,
                visibility = RESTRICTED,
            ),
        )
        assertPlural(card.verdict, Key.VERDICT_RISKY_PACKAGES, 1, count(1))
        assertPlural(
            card.summary,
            Key.SUMMARY_CATALOG_MATCH_LOW_PM,
            1,
            count(1),
            TextArg.Nested(plural(Key.SUMMARY_CATEGORY_COUNT, 1, count(1))),
            count(0),
        )
    }

    @Test
    fun `thanox shared storage low inventory and restricted visibility verdicts`() {
        val thanox = mapper.map(readyReport(thanox = ThanoxIpcReport(ThanoxIpcState.MATCHED, "iface", "detail")))
        assertMessage(thanox.verdict, Key.VERDICT_THANOX)
        assertMessage(thanox.summary, Key.SUMMARY_THANOX_MATCHED)

        val shared = mapper.map(readyReport(sharedDenied = true))
        assertMessage(shared.verdict, Key.VERDICT_SHARED_STORAGE_DENIED)
        assertMessage(shared.summary, Key.SUMMARY_SHARED_STORAGE_DENIED)

        val lowPm = mapper.map(readyReport(lowPm = true, visibleCount = 4))
        assertMessage(lowPm.verdict, Key.VERDICT_LOW_PM)
        assertPlural(lowPm.summary, Key.SUMMARY_LOW_PM_INVENTORY, 4, count(4))

        val restricted = mapper.map(readyReport(visibility = RESTRICTED))
        assertMessage(restricted.verdict, Key.VERDICT_VISIBILITY_LIMITED)
        assertMessage(restricted.summary, Key.SUMMARY_VISIBILITY_RESTRICTED)
    }

    @Test
    fun `unknown visibility summary preserves raw issue or falls back`() {
        val withIssue = mapper.map(readyReport(visibility = UNKNOWN, issues = listOf("raw inventory issue", "second")))
        assertMessage(withIssue.verdict, Key.VERDICT_INVENTORY_UNAVAILABLE)
        assertLiteral(withIssue.summary, "raw inventory issue")

        val fallback = mapper.map(readyReport(visibility = UNKNOWN))
        assertMessage(fallback.verdict, Key.VERDICT_INVENTORY_UNAVAILABLE)
        assertMessage(fallback.summary, Key.SUMMARY_VISIBILITY_UNKNOWN_FALLBACK)
    }

    @Test
    fun `incomplete behavior thanox history verdicts and summaries`() {
        val behavior = mapper.map(readyReport(behavior = listOf(check(HmaCheckKind.PACKAGE_INFO_EXCEPTION, HmaCheckState.UNAVAILABLE))))
        assertMessage(behavior.verdict, Key.VERDICT_BEHAVIOR_INCOMPLETE)
        assertMessage(behavior.summary, Key.SUMMARY_BEHAVIOR_INCOMPLETE)

        val thanox = mapper.map(readyReport(thanox = ThanoxIpcReport(ThanoxIpcState.UNAVAILABLE)))
        assertMessage(thanox.verdict, Key.VERDICT_THANOX_INCOMPLETE)
        assertMessage(thanox.summary, Key.SUMMARY_THANOX_INCOMPLETE)

        val history = mapper.map(readyReport(history = PackageChangeHistory(PackageChangeHistoryState.INVALID_RESPONSE)))
        assertMessage(history.verdict, Key.VERDICT_HISTORY_INCOMPLETE)
        assertMessage(history.summary, Key.SUMMARY_HISTORY_INCOMPLETE)
    }

    @Test
    fun `observed package changes produce history verdict and plural summary`() {
        val matched = listOf(target("Alpha", ROOT_TOOL), target("Beta", PRIVACY_BYPASS))
        val card = mapper.map(readyReport(history = PackageChangeHistory(PackageChangeHistoryState.AVAILABLE, matchedTargets = matched)))
        assertMessage(card.verdict, Key.VERDICT_HISTORY_OBSERVED)
        assertPlural(card.summary, Key.SUMMARY_HISTORY_MATCHED, 2, count(2))
        assertEquals(2, card.packageHistory?.packages?.size)
    }

    private fun consistent() = HmaCheckKind.entries.map { check(it, HmaCheckState.CONSISTENT) }
}
