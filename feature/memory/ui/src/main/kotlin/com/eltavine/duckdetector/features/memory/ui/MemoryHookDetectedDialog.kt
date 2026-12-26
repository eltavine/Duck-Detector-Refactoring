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

package com.eltavine.duckdetector.features.memory.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CrisisAlert
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.detector.DetectorAlert
import io.github.xiaotong6666.uihelper.dialog.AdaptiveDetailsDialog

private const val MAX_VISIBLE_HOOK_FINDINGS = 3

/**
 * Alerts the user when the Memory detector's completed domain report contains hook traces, or
 * when its display projection no longer preserves synthetic hook evidence.
 *
 * The alert is produced from the raw Memory report before card projection, so hooks that
 * rewrite presentation fields cannot suppress this dialog. A projection integrity mismatch is
 * reported as its own alert item; other detector findings do not claim that this process is hooked.
 */
@Composable
internal fun MemoryHookDetectedDialog(
    alert: DetectorAlert,
    onDismiss: () -> Unit,
) {
    if (alert.count <= 0) return
    val visibleItems = alert.items.take(MAX_VISIBLE_HOOK_FINDINGS)
    val remainingCount = (alert.count - visibleItems.size).coerceAtLeast(0)

    AdaptiveDetailsDialog(
        show = true,
        title = stringResource(R.string.memory_hook_detected_title),
        summary = stringResource(R.string.memory_hook_detected_summary),
        icon = Icons.Rounded.CrisisAlert,
        closeLabel = stringResource(R.string.memory_hook_detected_close),
        onDismiss = onDismiss,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                text = stringResource(R.string.memory_hook_detected_count, alert.count),
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
            visibleItems.forEach { item ->
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = item.label,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    item.detail?.takeIf { it.isNotBlank() }?.let { detail ->
                        Text(
                            text = detail,
                            style = if (item.detailMonospace) {
                                MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace)
                            } else {
                                MaterialTheme.typography.bodySmall
                            },
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
            if (remainingCount > 0) {
                Text(
                    text = stringResource(R.string.memory_hook_detected_more, remainingCount),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
