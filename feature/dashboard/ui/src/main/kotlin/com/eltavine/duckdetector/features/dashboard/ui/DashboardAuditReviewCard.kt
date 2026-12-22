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

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ReportProblem
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.core.ui.components.DuckIcon
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.detector.DetectorSession

/**
 * Compact alert rendered above the overview when one or more card integrity audits report
 * observations requiring review. Deliberately avoids `DetectorStatus` so status constructor
 * interception cannot suppress or recolor this banner.
 */
@Composable
internal fun DashboardAuditReviewCard(
    detectors: List<DetectorSession>,
    modifier: Modifier = Modifier,
) {
    val flagged = detectors.mapNotNull { session ->
        val block by session.auditReview.collectAsState()
        block?.let { session.id.value to it }
    }
    if (flagged.isEmpty()) return

    val distinctDetails = flagged.flatMap { (_, block) ->
        block.rows.mapNotNull { row ->
            val detail = row.detail?.takeIf(String::isNotBlank)
            if (detail != null) "${row.label}: ${row.value} ($detail)" else "${row.label}: ${row.value}"
        }
    }.distinct().take(4)

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(MaterialTheme.shapes.large)
            .background(MaterialTheme.colorScheme.errorContainer)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            DuckIcon(
                imageVector = Icons.Rounded.ReportProblem,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
                tint = MaterialTheme.colorScheme.onErrorContainer,
            )
            WrapSafeText(
                text = stringResource(R.string.dashboard_audit_review_title, flagged.size),
                style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                color = MaterialTheme.colorScheme.onErrorContainer,
            )
        }
        WrapSafeText(
            text = stringResource(R.string.dashboard_audit_review_body),
            style = DuckTypography.Footnote,
            color = MaterialTheme.colorScheme.onErrorContainer,
        )
        distinctDetails.forEach { line ->
            WrapSafeText(
                text = line,
                style = DuckTypography.PanelCaption,
                color = MaterialTheme.colorScheme.onErrorContainer.copy(alpha = 0.88f),
            )
        }
    }
}
