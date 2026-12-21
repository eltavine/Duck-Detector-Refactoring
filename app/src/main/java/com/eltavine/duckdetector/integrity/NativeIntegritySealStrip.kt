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

package com.eltavine.duckdetector.integrity

import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.R
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.scan.integrity.ConsistencyReport
import com.eltavine.duckdetector.core.scan.integrity.IntegrityCheckOutcome
import com.eltavine.duckdetector.core.scan.integrity.isMismatch
import java.nio.ByteBuffer

private const val COMPACT_PILL_WIDTH_PX = 160
private const val MISMATCH_PILL_WIDTH_PX = 248
private const val PILL_HEIGHT_PX = 30

/**
 * Compact, theme-matched dashboard witness seal row whose badge is rasterized directly from
 * native RGBA8888 pixels. Decoupled from `DetectorStatus` so status hooks cannot recolor it.
 */
@Composable
internal fun NativeIntegritySealStrip(
    sealPort: NativeVerdictSealPort,
    epochId: Long,
    integrity: ConsistencyReport,
    modifier: Modifier = Modifier,
) {
    val isDarkTheme = MaterialTheme.colorScheme.surface.luminance() < 0.5f
    val isMismatch = integrity.outcome.isMismatch()
    val widthPx = if (isMismatch) MISMATCH_PILL_WIDTH_PX else COMPACT_PILL_WIDTH_PX
    val widthDp = if (isMismatch) 148.dp else 96.dp
    val sealBitmap = remember(sealPort, epochId, integrity, isDarkTheme, widthPx) {
        buildSealBitmap(sealPort, epochId, integrity, isDarkTheme, widthPx, PILL_HEIGHT_PX)
    }

    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 4.dp, vertical = 2.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = stringResource(R.string.integrity_seal_label),
            style = DuckTypography.Footnote,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
        )
        if (sealBitmap != null) {
            Image(
                bitmap = sealBitmap,
                contentDescription = sealContentDescription(integrity),
                modifier = Modifier
                    .width(widthDp)
                    .height(18.dp),
                contentScale = ContentScale.Fit,
            )
        } else {
            Text(
                text = stringResource(R.string.integrity_seal_unavailable),
                style = DuckTypography.Footnote,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
            )
        }
    }
}

private fun buildSealBitmap(
    sealPort: NativeVerdictSealPort,
    epochId: Long,
    integrity: ConsistencyReport,
    isDarkTheme: Boolean,
    widthPx: Int,
    heightPx: Int,
): ImageBitmap? {
    val rgba = sealPort.renderSealPixels(
        epochId = epochId,
        integrity = integrity,
        isDarkTheme = isDarkTheme,
        width = widthPx,
        height = heightPx,
    ) ?: return null
    if (rgba.size != widthPx * heightPx * 4) return null
    return try {
        val bitmap = Bitmap.createBitmap(widthPx, heightPx, Bitmap.Config.ARGB_8888)
        bitmap.copyPixelsFromBuffer(ByteBuffer.wrap(rgba))
        bitmap.asImageBitmap()
    } catch (_: RuntimeException) {
        null
    }
}

private fun sealContentDescription(integrity: ConsistencyReport): String = when {
    integrity.outcome.isMismatch() -> "Native integrity seal: inconsistent state observed"
    integrity.outcome == IntegrityCheckOutcome.AUDIT_REVIEW -> "Native integrity seal: review observations"
    integrity.outcome == IntegrityCheckOutcome.VERIFIED -> "Native integrity seal: verified"
    else -> "Native integrity seal: unavailable"
}
