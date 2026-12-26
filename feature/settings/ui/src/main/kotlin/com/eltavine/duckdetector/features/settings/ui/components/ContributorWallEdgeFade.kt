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

package com.eltavine.duckdetector.features.settings.ui.components

import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.unit.dp
import kotlin.math.ceil

/** Keep two pixels past the opaque stop; overlapping strips use the full mask instead. */
internal fun wallFadeClipEdge(fade: Float, extent: Float): Float? {
    if (!fade.isFinite() || !extent.isFinite() || fade <= 0f || extent <= 0f) return null
    return (ceil(fade) + 2f).takeIf { it * 2f < extent }
}

internal fun Modifier.wallEdgeFade(): Modifier =
    graphicsLayer { compositingStrategy = CompositingStrategy.Offscreen }
        .drawWithCache {
            val fade = 36.dp.toPx().coerceAtMost(size.minDimension / 4)
            fun stops(fraction: Float) = arrayOf(
                0f to Color.Transparent,
                fraction * 0.4f to Color.Black.copy(alpha = 0.35f),
                fraction to Color.Black,
                1f - fraction to Color.Black,
                1f - fraction * 0.4f to Color.Black.copy(alpha = 0.35f),
                1f to Color.Transparent,
            )
            val horizontal = Brush.horizontalGradient(*stops(fade / size.width))
            val vertical = Brush.verticalGradient(*stops(fade / size.height))
            val edgeX = wallFadeClipEdge(fade, size.width)
            val edgeY = wallFadeClipEdge(fade, size.height)
            onDrawWithContent {
                drawContent()
                // Clip the full-size gradients so the stops and corner alpha stay unchanged.
                if (edgeX == null) {
                    drawRect(horizontal, blendMode = BlendMode.DstIn)
                } else {
                    clipRect(right = edgeX) { drawRect(horizontal, blendMode = BlendMode.DstIn) }
                    clipRect(left = size.width - edgeX) { drawRect(horizontal, blendMode = BlendMode.DstIn) }
                }
                if (edgeY == null) {
                    drawRect(vertical, blendMode = BlendMode.DstIn)
                } else {
                    clipRect(bottom = edgeY) { drawRect(vertical, blendMode = BlendMode.DstIn) }
                    clipRect(top = size.height - edgeY) { drawRect(vertical, blendMode = BlendMode.DstIn) }
                }
            }
        }
