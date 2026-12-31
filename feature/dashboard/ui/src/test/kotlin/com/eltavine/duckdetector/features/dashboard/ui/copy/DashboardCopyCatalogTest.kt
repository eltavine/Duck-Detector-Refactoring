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

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardCopyKey
import com.eltavine.duckdetector.features.dashboard.ui.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DashboardCopyCatalogTest {

    @Test
    fun `catalog binds every dashboard copy key exactly once`() {
        val keys = DashboardCopyKey.entries
        assertEquals(keys.toSet(), DashboardCopyCatalog.keys)
        assertEquals(keys.size, DashboardCopyCatalog.size)
        for (key in keys) {
            assertNotNull("missing binding for $key", DashboardCopyCatalog[key])
        }
    }

    @Test
    fun `catalog binds each key to the matching dashboard copy string resource`() {
        for (key in DashboardCopyKey.entries) {
            val entry = DashboardCopyCatalog[key]
            assertTrue("$key must bind a string resource", entry is CopyEntry.Text)
            assertEquals(
                "resource binding for $key",
                expectedResourceId(key),
                (entry as CopyEntry.Text).resourceId,
            )
        }
    }

    @Test
    fun `catalog resource bindings stay unique`() {
        val resourceIds = DashboardCopyKey.entries.map { key ->
            (DashboardCopyCatalog[key] as CopyEntry.Text).resourceId
        }
        assertEquals(resourceIds.size, resourceIds.toSet().size)
    }

    private fun expectedResourceId(key: DashboardCopyKey): Int = when (key) {
        DashboardCopyKey.EXPORT_REPORT_HINT -> R.string.dashboard_copy_export_report_hint
        DashboardCopyKey.RESCAN -> R.string.dashboard_copy_rescan
        DashboardCopyKey.REPORT_SAVED -> R.string.dashboard_copy_report_saved
        DashboardCopyKey.REPORT_SAVE_FAILED -> R.string.dashboard_copy_report_save_failed
        DashboardCopyKey.REPORT_SAVE_FAILED_UNKNOWN -> R.string.dashboard_copy_report_save_failed_unknown
        DashboardCopyKey.BUILD_TIME_UTC -> R.string.dashboard_copy_build_time_utc
        DashboardCopyKey.LOADING_TITLE -> R.string.dashboard_copy_loading_title
        DashboardCopyKey.LOADING_SUMMARY -> R.string.dashboard_copy_loading_summary
        DashboardCopyKey.SEVERITY_HIGH -> R.string.dashboard_copy_severity_high
        DashboardCopyKey.SEVERITY_MEDIUM -> R.string.dashboard_copy_severity_medium
        DashboardCopyKey.SEVERITY_CHECK -> R.string.dashboard_copy_severity_check
        DashboardCopyKey.SEVERITY_CLEAR -> R.string.dashboard_copy_severity_clear
        DashboardCopyKey.VERSION_LABEL -> R.string.dashboard_copy_version_label
        DashboardCopyKey.SECURITY_OVERVIEW -> R.string.dashboard_copy_security_overview
        DashboardCopyKey.SCAN_COMPLETED_TITLE -> R.string.dashboard_copy_scan_completed_title
        DashboardCopyKey.DURATION_MS -> R.string.dashboard_copy_duration_ms
        DashboardCopyKey.DURATION_SECONDS -> R.string.dashboard_copy_duration_seconds
        DashboardCopyKey.FOCUS_PAIR -> R.string.dashboard_copy_focus_pair
        DashboardCopyKey.HEADLINE_DANGER -> R.string.dashboard_copy_headline_danger
        DashboardCopyKey.HEADLINE_WARNING -> R.string.dashboard_copy_headline_warning
        DashboardCopyKey.HEADLINE_INFO -> R.string.dashboard_copy_headline_info
        DashboardCopyKey.HEADLINE_READY -> R.string.dashboard_copy_headline_ready
        DashboardCopyKey.HEADLINE_PENDING -> R.string.dashboard_copy_headline_pending
        DashboardCopyKey.HEADLINE_OK -> R.string.dashboard_copy_headline_ok
        DashboardCopyKey.SUMMARY_DANGER -> R.string.dashboard_copy_summary_danger
        DashboardCopyKey.SUMMARY_WARNING -> R.string.dashboard_copy_summary_warning
        DashboardCopyKey.SUMMARY_INFO -> R.string.dashboard_copy_summary_info
        DashboardCopyKey.SUMMARY_READY -> R.string.dashboard_copy_summary_ready
        DashboardCopyKey.SUMMARY_PENDING -> R.string.dashboard_copy_summary_pending
        DashboardCopyKey.SUMMARY_OK -> R.string.dashboard_copy_summary_ok
        DashboardCopyKey.METRIC_DANGER -> R.string.dashboard_copy_metric_danger
        DashboardCopyKey.METRIC_WARNING -> R.string.dashboard_copy_metric_warning
        DashboardCopyKey.METRIC_READY -> R.string.dashboard_copy_metric_ready
        DashboardCopyKey.METRIC_PENDING -> R.string.dashboard_copy_metric_pending
        DashboardCopyKey.FINDING_SCAN_STATUS_TITLE -> R.string.dashboard_copy_finding_scan_status_title
        DashboardCopyKey.FINDING_SCAN_STATUS_HEADLINE -> R.string.dashboard_copy_finding_scan_status_headline
        DashboardCopyKey.FINDING_SCAN_STATUS_DETAIL -> R.string.dashboard_copy_finding_scan_status_detail
        DashboardCopyKey.FINDING_OVERVIEW_TITLE -> R.string.dashboard_copy_finding_overview_title
        DashboardCopyKey.FINDING_OVERVIEW_HEADLINE -> R.string.dashboard_copy_finding_overview_headline
        DashboardCopyKey.FINDING_OVERVIEW_DETAIL -> R.string.dashboard_copy_finding_overview_detail
        DashboardCopyKey.DETECTORS_SECTION_TITLE -> R.string.dashboard_copy_detectors_section_title
        DashboardCopyKey.DETECTORS_COUNT -> R.string.dashboard_copy_detectors_count
    }
}
