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

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardCopyKey
import com.eltavine.duckdetector.features.dashboard.ui.R

/** Binds every dashboard-owned copy key to one of the dashboard's own Android string resources. */
val DashboardCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.from(DashboardCopyKey.entries) { key ->
    when (key) {
        DashboardCopyKey.EXPORT_REPORT_HINT -> CopyEntry.Text(R.string.dashboard_copy_export_report_hint)
        DashboardCopyKey.RESCAN -> CopyEntry.Text(R.string.dashboard_copy_rescan)
        DashboardCopyKey.REPORT_SAVED -> CopyEntry.Text(R.string.dashboard_copy_report_saved)
        DashboardCopyKey.REPORT_SAVE_FAILED -> CopyEntry.Text(R.string.dashboard_copy_report_save_failed)
        DashboardCopyKey.REPORT_SAVE_FAILED_UNKNOWN -> CopyEntry.Text(R.string.dashboard_copy_report_save_failed_unknown)
        DashboardCopyKey.BUILD_TIME_UTC -> CopyEntry.Text(R.string.dashboard_copy_build_time_utc)
        DashboardCopyKey.LOADING_TITLE -> CopyEntry.Text(R.string.dashboard_copy_loading_title)
        DashboardCopyKey.LOADING_SUMMARY -> CopyEntry.Text(R.string.dashboard_copy_loading_summary)
        DashboardCopyKey.SEVERITY_HIGH -> CopyEntry.Text(R.string.dashboard_copy_severity_high)
        DashboardCopyKey.SEVERITY_MEDIUM -> CopyEntry.Text(R.string.dashboard_copy_severity_medium)
        DashboardCopyKey.SEVERITY_CHECK -> CopyEntry.Text(R.string.dashboard_copy_severity_check)
        DashboardCopyKey.SEVERITY_CLEAR -> CopyEntry.Text(R.string.dashboard_copy_severity_clear)
        DashboardCopyKey.VERSION_LABEL -> CopyEntry.Text(R.string.dashboard_copy_version_label)
        DashboardCopyKey.SECURITY_OVERVIEW -> CopyEntry.Text(R.string.dashboard_copy_security_overview)
        DashboardCopyKey.SCAN_COMPLETED_TITLE -> CopyEntry.Text(R.string.dashboard_copy_scan_completed_title)
        DashboardCopyKey.DURATION_MS -> CopyEntry.Text(R.string.dashboard_copy_duration_ms)
        DashboardCopyKey.DURATION_SECONDS -> CopyEntry.Text(R.string.dashboard_copy_duration_seconds)
        DashboardCopyKey.FOCUS_PAIR -> CopyEntry.Text(R.string.dashboard_copy_focus_pair)
        DashboardCopyKey.HEADLINE_DANGER -> CopyEntry.Text(R.string.dashboard_copy_headline_danger)
        DashboardCopyKey.HEADLINE_WARNING -> CopyEntry.Text(R.string.dashboard_copy_headline_warning)
        DashboardCopyKey.HEADLINE_INFO -> CopyEntry.Text(R.string.dashboard_copy_headline_info)
        DashboardCopyKey.HEADLINE_READY -> CopyEntry.Text(R.string.dashboard_copy_headline_ready)
        DashboardCopyKey.HEADLINE_PENDING -> CopyEntry.Text(R.string.dashboard_copy_headline_pending)
        DashboardCopyKey.HEADLINE_OK -> CopyEntry.Text(R.string.dashboard_copy_headline_ok)
        DashboardCopyKey.SUMMARY_DANGER -> CopyEntry.Text(R.string.dashboard_copy_summary_danger)
        DashboardCopyKey.SUMMARY_WARNING -> CopyEntry.Text(R.string.dashboard_copy_summary_warning)
        DashboardCopyKey.SUMMARY_INFO -> CopyEntry.Text(R.string.dashboard_copy_summary_info)
        DashboardCopyKey.SUMMARY_READY -> CopyEntry.Text(R.string.dashboard_copy_summary_ready)
        DashboardCopyKey.SUMMARY_PENDING -> CopyEntry.Text(R.string.dashboard_copy_summary_pending)
        DashboardCopyKey.SUMMARY_OK -> CopyEntry.Text(R.string.dashboard_copy_summary_ok)
        DashboardCopyKey.METRIC_DANGER -> CopyEntry.Text(R.string.dashboard_copy_metric_danger)
        DashboardCopyKey.METRIC_WARNING -> CopyEntry.Text(R.string.dashboard_copy_metric_warning)
        DashboardCopyKey.METRIC_READY -> CopyEntry.Text(R.string.dashboard_copy_metric_ready)
        DashboardCopyKey.METRIC_PENDING -> CopyEntry.Text(R.string.dashboard_copy_metric_pending)
        DashboardCopyKey.FINDING_SCAN_STATUS_TITLE -> CopyEntry.Text(R.string.dashboard_copy_finding_scan_status_title)
        DashboardCopyKey.FINDING_SCAN_STATUS_HEADLINE -> CopyEntry.Text(R.string.dashboard_copy_finding_scan_status_headline)
        DashboardCopyKey.FINDING_SCAN_STATUS_DETAIL -> CopyEntry.Text(R.string.dashboard_copy_finding_scan_status_detail)
        DashboardCopyKey.FINDING_OVERVIEW_TITLE -> CopyEntry.Text(R.string.dashboard_copy_finding_overview_title)
        DashboardCopyKey.FINDING_OVERVIEW_HEADLINE -> CopyEntry.Text(R.string.dashboard_copy_finding_overview_headline)
        DashboardCopyKey.FINDING_OVERVIEW_DETAIL -> CopyEntry.Text(R.string.dashboard_copy_finding_overview_detail)
        DashboardCopyKey.DETECTORS_SECTION_TITLE -> CopyEntry.Text(R.string.dashboard_copy_detectors_section_title)
        DashboardCopyKey.DETECTORS_COUNT -> CopyEntry.Text(R.string.dashboard_copy_detectors_count)
    }
}
