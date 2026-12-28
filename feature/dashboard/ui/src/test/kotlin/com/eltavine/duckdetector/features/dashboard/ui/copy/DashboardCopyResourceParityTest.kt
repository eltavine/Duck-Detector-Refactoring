/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.dashboard.ui.copy

import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DashboardCopyResourceParityTest {

    @Test
    fun `default english and simplified chinese define every dashboard copy key`() {
        val english = englishTemplates()
        val chinese = chineseTemplates()
        for (key in DashboardCopyKey.entries) {
            val name = DashboardCopyTests.name(key)
            assertTrue("missing default resource $name", name in english)
            assertTrue("missing zh-rCN resource $name", name in chinese)
            assertTrue("blank default resource $name", english.getValue(name).isNotBlank())
            assertTrue("blank zh-rCN resource $name", chinese.getValue(name).isNotBlank())
            if (key != DashboardCopyKey.HEADLINE_OK && key != DashboardCopyKey.VERSION_LABEL) {
                assertNotEquals("zh-rCN must translate $name", english.getValue(name), chinese.getValue(name))
            }
        }
    }

    @Test
    fun `simplified chinese templates keep the same ordered placeholders as english`() {
        val english = englishTemplates()
        val chinese = chineseTemplates()
        for (key in DashboardCopyKey.entries) {
            val name = DashboardCopyTests.name(key)
            val englishTemplate = english.getValue(name)
            val chineseTemplate = chinese.getValue(name)
            val englishPlaceholders = placeholders(englishTemplate)
            val chinesePlaceholders = placeholders(chineseTemplate)
            assertEquals("$name placeholders", englishPlaceholders, chinesePlaceholders)
            assertEquals("$name positional placeholders", (1..englishPlaceholders.size).toList(), englishPlaceholders)
            assertNoStrayPercent(englishTemplate, "$name default")
            assertNoStrayPercent(chineseTemplate, "$name zh-rCN")
        }
    }

    @Test
    fun `legacy dashboard string resources remain available in both maintained locales`() {
        val english = englishTemplates()
        val chinese = chineseTemplates()
        for (name in LEGACY_KEYS) {
            assertTrue("legacy default resource $name was removed", name in english)
            assertTrue("legacy zh-rCN resource $name was removed", name in chinese)
        }
    }

    @Test
    fun `other locales only keep their carried resources and do not define unconfirmed dashboard copy`() {
        val newNames = DashboardCopyKey.entries.map { DashboardCopyTests.name(it) }.toSet()
        for (localeDir in DashboardCopyTestResources.carriedLocaleDirs) {
            val templates = DashboardCopyTestResources.stringTemplates(localeDir)
            val unexpected = templates.keys.intersect(newNames)
            assertTrue("$localeDir must not carry unconfirmed copy: $unexpected", unexpected.isEmpty())
        }
    }

    private fun englishTemplates(): Map<String, String> =
        DashboardCopyTestResources.stringTemplates(DashboardCopyTestResources.DEFAULT_LOCALE)

    private fun chineseTemplates(): Map<String, String> =
        DashboardCopyTestResources.stringTemplates(DashboardCopyTestResources.SIMPLIFIED_CHINESE)

    private fun placeholders(template: String): List<Int> =
        PLACEHOLDER.findAll(template).map { it.groupValues[1].toInt() }.toList()

    private fun assertNoStrayPercent(template: String, label: String) {
        val stripped = PLACEHOLDER.replace(template, "")
        assertFalse("$label contains a stray percent in: $template", stripped.contains('%'))
    }

    private object DashboardCopyTests {
        fun name(key: DashboardCopyKey): String = DashboardCopyTestResources.resourceName(key)
    }

    private companion object {
        val PLACEHOLDER = Regex("%(\\d+)\\$[a-z]")

        val LEGACY_KEYS = listOf(
            "dashboard_export_report_hint",
            "dashboard_report_saved",
            "dashboard_report_save_failed",
            "dashboard_report_save_failed_unknown",
            "dashboard_build_time_utc",
            "dashboard_loading_title",
            "dashboard_loading_summary",
            "dashboard_severity_high",
            "dashboard_severity_medium",
            "dashboard_severity_check",
            "dashboard_severity_clear",
            "dashboard_version_label",
            "dashboard_security_overview",
            "dashboard_scan_completed_title",
            "dashboard_duration_ms",
            "dashboard_duration_seconds",
            "dashboard_focus_pair",
            "dashboard_headline_danger",
            "dashboard_headline_warning",
            "dashboard_headline_info",
            "dashboard_headline_ready",
            "dashboard_headline_pending",
            "dashboard_headline_ok",
            "dashboard_summary_danger",
            "dashboard_summary_warning",
            "dashboard_summary_info",
            "dashboard_summary_ready",
            "dashboard_summary_pending",
            "dashboard_summary_ok",
            "dashboard_metric_danger",
            "dashboard_metric_warning",
            "dashboard_metric_ready",
            "dashboard_metric_pending",
            "dashboard_finding_scan_status_title",
            "dashboard_finding_scan_status_headline",
            "dashboard_finding_scan_status_detail",
            "dashboard_finding_overview_title",
            "dashboard_finding_overview_headline",
            "dashboard_finding_overview_detail",
            "dashboard_detectors_section_title",
            "dashboard_detectors_count",
        )
    }
}
