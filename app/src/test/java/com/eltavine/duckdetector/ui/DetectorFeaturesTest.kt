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

package com.eltavine.duckdetector.ui

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardCopyKey
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardCopyMapper
import com.eltavine.duckdetector.features.dashboard.presentation.model.OverviewVerdict
import com.eltavine.duckdetector.features.dashboard.ui.copy.DashboardCopyCatalog
import com.eltavine.duckdetector.sdk.DetectorCatalog
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DetectorFeaturesTest {

    @Test
    fun `every catalogued detector has exactly one card, started in catalog order`() {
        assertEquals(DetectorCatalog.all.map { it.id }, DetectorFeatures.all.map { it.id })
    }

    @Test
    fun `every declared consent has one card, under the detector that declares it`() {
        assertEquals(
            DetectorCatalog.all.flatMap { detector -> detector.consents.map { detector.id to it.id } },
            DetectorFeatures.consentCards.map { it.detectorId to it.consent.id },
        )
    }

    @Test
    fun `application catalog includes dashboard and detector copy bindings`() {
        val bound = DetectorFeatures.copyCatalog.keys
        val missingDashboard = DashboardCopyCatalog.keys - bound
        assertTrue("app catalog is missing dashboard keys: $missingDashboard", missingDashboard.isEmpty())

        val missingDetector = DetectorFeatures.all.flatMap { it.copyCatalog.keys }.toSet() - bound
        assertTrue("app catalog is missing detector keys: $missingDetector", missingDetector.isEmpty())
    }

    @Test
    fun `dashboard overview can resolve nested detector titles through the application catalog`() {
        val detectorTitleKeys = DetectorFeatures.all
            .mapNotNull { feature ->
                feature.copyCatalog.keys.firstOrNull { it.toString() == "TITLE" }
            }
            .take(2)
        assertEquals(2, detectorTitleKeys.size)

        val overview = DashboardCopyMapper.overviewCopy(
            verdict = OverviewVerdict.DANGER,
            focusTitles = detectorTitleKeys.map { UiText.Message(it) },
            metrics = emptyList(),
            titleDescribesCompletedScan = false,
            scanDurationMillis = null,
            scanCompletedAtEpochMillis = null,
        )
        val usedKeys = mutableSetOf<CopyKey>()
        collectKeys(overview.title, usedKeys)
        collectKeys(overview.headline, usedKeys)
        collectKeys(overview.summary, usedKeys)

        assertTrue(DashboardCopyKey.FOCUS_PAIR in usedKeys)
        assertTrue(DashboardCopyKey.SUMMARY_DANGER in usedKeys)
        assertTrue(usedKeys.containsAll(detectorTitleKeys))
        val missing = usedKeys - DetectorFeatures.copyCatalog.keys
        assertTrue("overview would crash resolving keys: $missing", missing.isEmpty())
    }

    private fun collectKeys(text: UiText, keys: MutableSet<CopyKey>) {
        when (text) {
            is UiText.Literal -> Unit
            is UiText.Message -> {
                keys += text.key
                text.args.forEach { collectArgKeys(it, keys) }
            }
            is UiText.Plural -> {
                keys += text.key
                text.args.forEach { collectArgKeys(it, keys) }
            }
        }
    }

    private fun collectArgKeys(arg: TextArg, keys: MutableSet<CopyKey>) {
        when (arg) {
            is TextArg.Literal, is TextArg.Count -> Unit
            is TextArg.Nested -> collectKeys(arg.text, keys)
        }
    }
}
