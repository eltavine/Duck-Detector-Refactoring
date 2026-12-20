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
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.scan.integrity.ConsistencyReport
import com.eltavine.duckdetector.core.scan.integrity.IntegrityCheckOutcome
import com.eltavine.duckdetector.core.scan.integrity.isMismatch
import java.nio.ByteBuffer

private const val SEAL_WIDTH_PX = 512
private const val SEAL_HEIGHT_PX = 56
private const val EXPECTED_RGBA_BYTES = SEAL_WIDTH_PX * SEAL_HEIGHT_PX * 4

/**
 * Always-visible dashboard proof-of-life strip rendered directly from native RGBA8888 pixels.
 * Intentionally decoupled from `DetectorStatus` so status constructor hooks cannot recolor it.
 */
@Composable
internal fun NativeIntegritySealStrip(
    sealPort: NativeVerdictSealPort,
    epochId: Long,
    integrity: ConsistencyReport,
    modifier: Modifier = Modifier,
) {
    val sealBitmap = remember(sealPort, epochId, integrity) {
        buildSealBitmap(sealPort, epochId, integrity)
    }
    val shape = RoundedCornerShape(10.dp)
    if (sealBitmap != null) {
        Image(
            bitmap = sealBitmap,
            contentDescription = sealContentDescription(integrity),
            modifier = modifier
                .fillMaxWidth()
                .height(34.dp)
                .clip(shape),
            contentScale = ContentScale.FillBounds,
        )
    } else {
        Box(
            modifier = modifier
                .fillMaxWidth()
                .height(34.dp)
                .clip(shape)
                .background(MaterialTheme.colorScheme.surfaceContainerLow)
                .padding(horizontal = 12.dp),
            contentAlignment = Alignment.CenterStart,
        ) {
            Text(
                text = "Native integrity seal unavailable",
                style = MaterialTheme.typography.labelMedium,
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
): ImageBitmap? {
    val rgba = sealPort.renderSealPixels(
        epochId = epochId,
        integrity = integrity,
        width = SEAL_WIDTH_PX,
        height = SEAL_HEIGHT_PX,
    ) ?: return null
    if (rgba.size != EXPECTED_RGBA_BYTES) return null
    return try {
        val bitmap = Bitmap.createBitmap(SEAL_WIDTH_PX, SEAL_HEIGHT_PX, Bitmap.Config.ARGB_8888)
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
