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

package com.eltavine.duckdetector.features.dashboard.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ReportProblem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.scan.integrity.ConsistencyReport
import com.eltavine.duckdetector.core.scan.integrity.IntegrityCheckOutcome
import com.eltavine.duckdetector.core.ui.components.DuckIcon
import com.eltavine.duckdetector.core.ui.components.WrapSafeText

/**
 * Dedicated inconsistency alert that deliberately avoids `DetectorStatus` and status appearance
 * lookup so hooking `DetectorStatus.<init>` cannot hide or recolor integrity evidence.
 */
@Composable
internal fun DashboardIntegrityBanner(
    report: ConsistencyReport,
    modifier: Modifier = Modifier,
) {
    val detailRes = when (report.outcome) {
        IntegrityCheckOutcome.MISMATCH_STATUS -> R.string.dashboard_integrity_outcome_status
        IntegrityCheckOutcome.MISMATCH_REPORT -> R.string.dashboard_integrity_outcome_report
        IntegrityCheckOutcome.MISMATCH_EPOCH -> R.string.dashboard_integrity_outcome_epoch
        IntegrityCheckOutcome.MISMATCH_WITNESS -> R.string.dashboard_integrity_outcome_witness
        IntegrityCheckOutcome.MISMATCH_NATIVE_FLOOR -> R.string.dashboard_integrity_outcome_native_floor
        IntegrityCheckOutcome.AUDIT_REVIEW -> R.string.dashboard_integrity_outcome_audit_review
        IntegrityCheckOutcome.VERIFIED,
        IntegrityCheckOutcome.UNAVAILABLE,
        IntegrityCheckOutcome.NOT_EVALUATED -> return
    }
    val containerColor = MaterialTheme.colorScheme.errorContainer
    val contentColor = MaterialTheme.colorScheme.onErrorContainer

    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = containerColor,
        contentColor = contentColor,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.Top,
        ) {
            DuckIcon(
                imageVector = Icons.Rounded.ReportProblem,
                contentDescription = null,
                modifier = Modifier
                    .padding(top = 2.dp)
                    .size(20.dp),
                tint = contentColor,
            )
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                WrapSafeText(
                    text = stringResource(R.string.dashboard_integrity_banner_title),
                    style = DuckTypography.PanelTitle,
                    color = contentColor,
                )
                WrapSafeText(
                    text = stringResource(detailRes),
                    style = DuckTypography.PanelSupporting,
                    color = contentColor.copy(alpha = 0.9f),
                )
                if (report.flaggedDetectorKeys.isNotEmpty()) {
                    WrapSafeText(
                        text = stringResource(
                            R.string.dashboard_integrity_flagged_detectors,
                            report.flaggedDetectorKeys.joinToString(", "),
                        ),
                        style = DuckTypography.Footnote,
                        color = contentColor.copy(alpha = 0.85f),
                    )
                }
                if (report.artAuditFlaggedCount > 0 ||
                    report.stackMismatchCount > 0 ||
                    report.nativeDowngradeCount > 0
                ) {
                    WrapSafeText(
                        text = stringResource(
                            R.string.dashboard_integrity_counts_summary,
                            report.artAuditFlaggedCount,
                            report.stackMismatchCount,
                            report.nativeDowngradeCount,
                        ),
                        style = DuckTypography.Footnote,
                        color = contentColor.copy(alpha = 0.85f),
                    )
                }
            }
        }
    }
}
