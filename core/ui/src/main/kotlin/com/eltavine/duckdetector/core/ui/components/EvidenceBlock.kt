/*
 * Copyright 2026 Duck Apps Contributor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.eltavine.duckdetector.core.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.ui.R
import com.eltavine.duckdetector.core.ui.copyPlainTextToClipboard
import com.eltavine.duckdetector.core.ui.presentation.rememberStatusAppearance
import io.github.xiaotong6666.uihelper.fluent.FluentEvidenceContainer
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode

private val KEY_VALUE_SEGMENT_REGEX = Regex("""^[A-Za-z_][A-Za-z0-9_.\s-]{0,40}=\S.*$""")

/**
 * Detects raw pipe-delimited `key=value` technical probe output that should render in [EvidenceBlock].
 * Requires at least two non-blank `|`-separated segments and at least one segment shaped like a
 * `key=value` assignment so ordinary prose mentioning `|` and `=` is not misclassified.
 */
public fun isRawEvidenceText(text: String): Boolean {
    val segments = text.split('|').map { it.trim() }.filter { it.isNotEmpty() }
    if (segments.size < 2) return false
    return segments.any { KEY_VALUE_SEGMENT_REGEX.matches(it) }
}

/** Splits raw pipe-delimited probe output into trimmed non-blank display lines without altering content. */
public fun splitEvidenceLines(text: String): List<String> = text
    .split('|', '\n')
    .map { it.trim() }
    .filter { it.isNotEmpty() }

/** Reusable monospace block for raw probe evidence/logs with pipe-splitting and copy button. */
@Composable
public fun EvidenceBlock(
    rawText: String,
    modifier: Modifier = Modifier,
) {
    val lines = splitEvidenceLines(rawText)
    if (lines.isEmpty()) return
    val context = LocalContext.current
    val clipboardLabel = stringResource(android.R.string.copy)
    val copiedToast = stringResource(R.string.tee_diagnostic_copied_toast)
    FluentEvidenceContainer(
        lines = lines,
        onCopy = {
            copyPlainTextToClipboard(context, clipboardLabel, rawText, copiedToast)
        },
        copyContentDescription = clipboardLabel,
        modifier = modifier,
    )
}

/** Shared impact/diagnostic note row that promotes raw pipe-delimited probe logs into [EvidenceBlock] on Fluent. */
@Composable
public fun DetectorImpactRow(
    status: DetectorStatus,
    text: String,
    modifier: Modifier = Modifier,
) {
    val appearance = rememberStatusAppearance(status)
    val isFluent = LocalUiMode.current == UiMode.Fluent
    val useEvidenceBlock = isFluent && isRawEvidenceText(text)
    Row(
        modifier = modifier.fillMaxWidth().padding(vertical = if (isFluent) 2.dp else 0.dp),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Box(
            modifier = Modifier.padding(top = if (useEvidenceBlock) 6.dp else 2.dp).size(if (isFluent) 20.dp else 16.dp),
            contentAlignment = Alignment.Center,
        ) {
            DuckIcon(
                imageVector = appearance.icon,
                contentDescription = null,
                tint = appearance.iconTint,
                modifier = Modifier.size(if (isFluent) 17.dp else 16.dp),
            )
        }
        if (useEvidenceBlock) {
            EvidenceBlock(
                rawText = text,
                modifier = Modifier.weight(1f),
            )
        } else {
            WrapSafeText(
                text = text,
                modifier = Modifier.fillMaxWidth(),
                style = if (isFluent) {
                    MaterialTheme.typography.bodySmall.copy(lineHeight = 19.sp)
                } else {
                    MaterialTheme.typography.bodySmall
                },
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
