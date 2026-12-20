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
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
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
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.designsystem.theme.ShapeTokens
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveButton
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveCardActionGroup
import io.github.xiaotong6666.uihelper.adaptive.adaptiveBodyStyle
import io.github.xiaotong6666.uihelper.fluent.FluentStatusBackgrounds
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode
import top.yukonga.miuix.kmp.basic.Button as MiuixButton
import top.yukonga.miuix.kmp.basic.ButtonDefaults as MiuixButtonDefaults
import top.yukonga.miuix.kmp.basic.Text as MiuixText
import top.yukonga.miuix.kmp.theme.MiuixTheme

internal class PolicyAction(
    val label: String,
    val onClick: () -> Unit,
)

@Composable
internal fun PolicyActionsMiuix(card: StartupPolicyCardUi) {
    val primary = card.primaryActionLabel?.let { label ->
        card.onPrimaryAction?.let { onClick -> PolicyAction(label, onClick) }
    }
    val secondary = card.secondaryActionLabel?.let { label ->
        card.onSecondaryAction?.let { onClick -> PolicyAction(label, onClick) }
    }
    if (primary == null && secondary == null) return

    val actions = listOfNotNull(primary, secondary)
    if (actions.size == 1) {
        val action = actions.single()
        MiuixButton(
            onClick = action.onClick,
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
            colors = MiuixButtonDefaults.buttonColorsPrimary(),
        ) {
            MiuixText(text = action.label, style = MiuixTheme.textStyles.button)
        }
    } else {
        Row(
            modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            actions.forEachIndexed { index, action ->
                MiuixButton(
                    onClick = action.onClick,
                    modifier = Modifier.weight(1f),
                    colors = if (index == 0) {
                        MiuixButtonDefaults.buttonColorsPrimary()
                    } else {
                        MiuixButtonDefaults.buttonColors()
                    },
                ) {
                    MiuixText(text = action.label, style = MiuixTheme.textStyles.button)
                }
            }
        }
    }
}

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

/**
 * The card's choices. A required card leads with its recommended action above a quieter way out.
 * An optional consent gives both answers the same weight, so neither is nudged.
 */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
internal fun PolicyActions(
    card: StartupPolicyCardUi,
) {
    val primary = card.primaryActionLabel?.let { label ->
        card.onPrimaryAction?.let { onClick -> PolicyAction(label, onClick) }
    }
    val secondary = card.secondaryActionLabel?.let { label ->
        card.onSecondaryAction?.let { onClick -> PolicyAction(label, onClick) }
    }
    if (primary == null && secondary == null) {
        return
    }

    val actions = listOfNotNull(primary, secondary)
    if (LocalUiMode.current == UiMode.Fluent) {
        val labelStyle = adaptiveBodyStyle(materialStyle = MaterialTheme.typography.bodyMedium)
        AdaptiveCardActionGroup(
            labels = actions.map { it.label },
            weights = List(actions.size) { 1f },
            modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
            spacing = 8.dp,
            labelStyle = labelStyle,
        ) { index, modifier ->
            val action = actions[index]
            val prominent = index == 0
            AdaptiveButton(
                onClick = action.onClick,
                modifier = modifier,
                prominent = prominent,
                fluentSubtle = false,
            ) {
                Text(
                    text = action.label,
                    modifier = Modifier.padding(vertical = 4.dp),
                    style = labelStyle,
                    textAlign = TextAlign.Center,
                )
            }
        }
        return
    }
    if (LocalUiMode.current == UiMode.Glasmio) {
        actions.forEach { action ->
            AdaptiveButton(action.onClick, Modifier.fillMaxWidth(), prominent = action == primary) { Text(action.label) }
        }
        return
    }
    if (actions.size == 1) {
        val action = actions.single()
        Button(
            onClick = action.onClick,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = ButtonDefaults.MinHeight)
                .padding(top = 4.dp),
            shapes = ButtonDefaults.shapes(),
        ) {
            Text(text = action.label, maxLines = 1)
        }
        return
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        actions.forEachIndexed { index, action ->
            if (index == 0) {
                Button(
                    onClick = action.onClick,
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = ButtonDefaults.MinHeight),
                    shapes = ButtonDefaults.shapes(),
                ) {
                    Text(text = action.label, maxLines = 1)
                }
            } else {
                FilledTonalButton(
                    onClick = action.onClick,
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = ButtonDefaults.MinHeight),
                    shapes = ButtonDefaults.shapes(),
                ) {
                    Text(text = action.label, maxLines = 1)
                }
            }
        }
    }
}
