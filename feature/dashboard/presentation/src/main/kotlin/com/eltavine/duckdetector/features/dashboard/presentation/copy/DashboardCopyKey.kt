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

package com.eltavine.duckdetector.features.dashboard.presentation.copy

import com.eltavine.duckdetector.core.copy.CopyKey

/**
 * Stable copy keys for text the dashboard owns.
 *
 * Detector-sourced finding text is intentionally absent: it still arrives as canonical strings
 * from other features' detector summaries and is handled by the dashboard's legacy boundary.
 */
enum class DashboardCopyKey : CopyKey {
    EXPORT_REPORT_HINT,
    RESCAN,
    REPORT_SAVED,
    REPORT_SAVE_FAILED,
    REPORT_SAVE_FAILED_UNKNOWN,
    BUILD_TIME_UTC,
    LOADING_TITLE,
    LOADING_SUMMARY,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SEVERITY_CHECK,
    SEVERITY_CLEAR,
    VERSION_LABEL,
    SECURITY_OVERVIEW,
    SCAN_COMPLETED_TITLE,
    DURATION_MS,
    DURATION_SECONDS,
    FOCUS_PAIR,
    HEADLINE_DANGER,
    HEADLINE_WARNING,
    HEADLINE_INFO,
    HEADLINE_READY,
    HEADLINE_PENDING,
    HEADLINE_OK,
    SUMMARY_DANGER,
    SUMMARY_WARNING,
    SUMMARY_INFO,
    SUMMARY_READY,
    SUMMARY_PENDING,
    SUMMARY_OK,
    METRIC_DANGER,
    METRIC_WARNING,
    METRIC_READY,
    METRIC_PENDING,
    FINDING_SCAN_STATUS_TITLE,
    FINDING_SCAN_STATUS_HEADLINE,
    FINDING_SCAN_STATUS_DETAIL,
    FINDING_OVERVIEW_TITLE,
    FINDING_OVERVIEW_HEADLINE,
    FINDING_OVERVIEW_DETAIL,
    DETECTORS_SECTION_TITLE,
    DETECTORS_COUNT,
}
