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

package com.eltavine.duckdetector.ui.shell

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.designsystem.theme.ShapeTokens
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import io.github.neoruaa.glasmio.core.GlasmioTheme
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveButton
import io.github.xiaotong6666.uihelper.adaptive.adaptiveBodyStyle
import io.github.xiaotong6666.uihelper.fluent.FluentStatusBackgrounds
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode
import top.yukonga.miuix.kmp.basic.Text as MiuixText

private class PolicyAction(
    val label: String,
    val onClick: () -> Unit,
    val primary: Boolean,
)

private fun StartupPolicyCardUi.policyActions(): List<PolicyAction> = listOfNotNull(
    primaryActionLabel?.let { label ->
        onPrimaryAction?.let { onClick -> PolicyAction(label, onClick, primary = true) }
    },
    secondaryActionLabel?.let { label ->
        onSecondaryAction?.let { onClick -> PolicyAction(label, onClick, primary = false) }
    },
)

/** A card's state. One that still needs a decision is inverted, so it reads first in either theme. */
@Composable
internal fun PolicyStatusCapsule(
    label: String,
    tone: StartupPolicyTone,
) {
    val colorScheme = MaterialTheme.colorScheme
    val palette = DuckTheme.palette
    val isFluent = LocalUiMode.current == UiMode.Fluent
    val (container, content) = if (isFluent) {
        when (tone) {
            StartupPolicyTone.REQUIRED -> FluentStatusBackgrounds.caution to palette.caution
            StartupPolicyTone.READY -> FluentStatusBackgrounds.success to palette.positive
            StartupPolicyTone.ACKNOWLEDGED,
            StartupPolicyTone.SUPPORT -> palette.groupedInset to colorScheme.onSurfaceVariant
        }
    } else {
        when (tone) {
            StartupPolicyTone.REQUIRED -> colorScheme.onSurface to colorScheme.surface
            StartupPolicyTone.READY -> palette.groupedInset to colorScheme.onSurface
            StartupPolicyTone.ACKNOWLEDGED,
            StartupPolicyTone.SUPPORT -> palette.groupedInset to colorScheme.onSurfaceVariant
        }
    }
    WrapSafeText(
        text = label,
        modifier = Modifier
            .background(
                color = container,
                shape = if (isFluent) RoundedCornerShape(4.dp) else ShapeTokens.CornerFull,
            )
            .padding(horizontal = if (isFluent) 8.dp else 10.dp, vertical = 4.dp),
        style = DuckTypography.Caption,
        color = content,
    )
}

@Composable
internal fun PolicyActions(card: StartupPolicyCardUi) {
    val actions = card.policyActions()
    if (actions.isEmpty()) return
    val mode = LocalUiMode.current
    val spacing = if (mode == UiMode.Fluent) 8.dp else 10.dp
    val padding = when (mode) {
        UiMode.Miuix -> Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp)
        UiMode.Material, UiMode.Fluent -> Modifier.padding(top = 4.dp)
        UiMode.Glasmio -> Modifier
    }
    val buttons: @Composable (Modifier) -> Unit = { height ->
        Row(
            modifier = padding.fillMaxWidth().then(height),
            horizontalArrangement = Arrangement.spacedBy(spacing),
        ) {
            actions.forEach { action ->
                PolicyButton(action, Modifier.weight(1f).fillMaxHeight())
            }
        }
    }
    if (mode != UiMode.Glasmio) {
        buttons(Modifier.height(IntrinsicSize.Min))
        return
    }

    // Glasmio 0.1.7 fixes Large at 50 dp. Grow both buttons together for wrapped labels.
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val density = LocalDensity.current
        val measurer = rememberTextMeasurer()
        val style = MaterialTheme.typography.labelLarge.copy(
            fontSize = 17.sp,
            lineHeight = 18.sp,
            letterSpacing = GlasmioTheme.letterSpacing(0.sp),
            fontWeight = FontWeight(510),
        )
        val labelWidth = with(density) {
            val buttonWidth = (constraints.maxWidth - spacing.roundToPx() * (actions.size - 1)) / actions.size
            (buttonWidth - 2 * 20.dp.roundToPx()).coerceAtLeast(1)
        }
        val labelHeight = actions.maxOf { action ->
            measurer.measure(action.label, style, constraints = Constraints(maxWidth = labelWidth)).size.height
        }
        buttons(Modifier.height(maxOf(50.dp, with(density) { labelHeight.toDp() } + 16.dp)))
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun PolicyButton(action: PolicyAction, modifier: Modifier) {
    val mode = LocalUiMode.current
    if (mode == UiMode.Material) {
        if (action.primary) {
            Button(onClick = action.onClick, modifier = modifier, shapes = ButtonDefaults.shapes()) {
                Text(action.label, textAlign = TextAlign.Center)
            }
        } else {
            FilledTonalButton(onClick = action.onClick, modifier = modifier, shapes = ButtonDefaults.shapes()) {
                Text(action.label, textAlign = TextAlign.Center)
            }
        }
        return
    }
    AdaptiveButton(
        onClick = action.onClick,
        modifier = modifier,
        prominent = action.primary,
        fluentSubtle = false,
    ) {
        when (mode) {
            UiMode.Miuix -> MiuixText(action.label, style = DuckTypography.ActionLabel, textAlign = TextAlign.Center)
            UiMode.Fluent -> Text(
                text = action.label,
                modifier = Modifier.padding(vertical = 4.dp),
                style = adaptiveBodyStyle(MaterialTheme.typography.bodyMedium),
                textAlign = TextAlign.Center,
            )
            else -> Text(action.label, textAlign = TextAlign.Center)
        }
    }
}
