package com.eltavine.duckdetector.core.designsystem.components

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.progressBarRangeInfo
import androidx.compose.ui.semantics.semantics
import io.github.neoruaa.glasmio.icons.SfIcon
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.draw.clip
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.ProvideTextStyle
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.theme.DuckStyle
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.designsystem.theme.GlassContent
import io.github.neoruaa.glasmio.glass.GlasmioBackdropHost
import io.github.neoruaa.glasmio.glass.GlassEmphasis
import io.github.neoruaa.glasmio.glass.GlasmioBackdropProvider
import io.github.neoruaa.glasmio.glass.render.backdrops.emptyBackdrop
import io.github.neoruaa.glasmio.ui.GlasmioButton
import io.github.neoruaa.glasmio.ui.GlasmioIconButton
import io.github.neoruaa.glasmio.ui.GlasmioAlertDialog
import io.github.neoruaa.glasmio.ui.GlasmioAlertButtonSpec
import io.github.neoruaa.glasmio.ui.GlasmioAlertButtonRole
import io.github.neoruaa.glasmio.ui.GlasmioTopBar
import io.github.neoruaa.glasmio.ui.GlasmioTopBarStyle
import io.github.neoruaa.glasmio.ui.GlasmioGroupedList
import io.github.neoruaa.glasmio.ui.GlasmioListRow
import io.github.neoruaa.glasmio.ui.GlasmioSegmentedControl
import io.github.neoruaa.glasmio.ui.GlasmioSwitch

@Composable
public fun GlassActivityIndicator() {
    val transition = rememberInfiniteTransition(label = "Activity")
    val rotation = transition.animateFloat(
        initialValue = 0f, targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(900, easing = LinearEasing)), label = "Rotation",
    )
    GlassContent {
        SfIcon(
            "progress.indicator", null,
            modifier = Modifier.semantics { progressBarRangeInfo = ProgressBarRangeInfo.Indeterminate }
                .graphicsLayer { rotationZ = rotation.value },
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            size = 36.dp,
        )
    }
}

@Composable
public fun GlassBackBar(title: String, backLabel: String, onBack: () -> Unit) {
    GlassContent {
        GlasmioBackdropProvider(emptyBackdrop()) {
            GlasmioTopBar(
                title = title,
                navigation = {
                    GlasmioIconButton(onClick = onBack) {
                        SfIcon("chevron.backward", backLabel)
                    }
                },
            )
        }
    }
}

@Composable
public fun GlassPageTitle(title: String) {
    GlassContent {
        GlasmioBackdropProvider(emptyBackdrop()) {
            GlasmioTopBar(title, Modifier.statusBarsPadding(), style = GlasmioTopBarStyle.CompactLargeTitle)
        }
    }
}

@Composable
public fun GlassDecisionDialog(
    title: String,
    message: String,
    confirmLabel: String,
    dismissLabel: String,
    onConfirm: () -> Unit,
    onDismissButton: () -> Unit,
    onDismissRequest: () -> Unit,
) {
    GlassContent {
        GlasmioBackdropProvider(emptyBackdrop()) {
            GlasmioAlertDialog(
                onDismissRequest = onDismissRequest,
                title = title,
                message = message,
                buttons = listOf(
                    GlasmioAlertButtonSpec(dismissLabel, onDismissButton, GlasmioAlertButtonRole.Cancel),
                    GlasmioAlertButtonSpec(confirmLabel, onConfirm),
                ),
            )
        }
    }
}

@Composable
public fun GlassStylePicker(onSelect: (DuckStyle) -> Unit, modifier: Modifier = Modifier) {
    GlassContent {
        GlasmioBackdropHost(sampledColor = DuckTheme.palette.groupedSurface, modifier = modifier.fillMaxWidth().height(40.dp)) {
            GlasmioSegmentedControl(
                items = DuckStyle.available().map { it to it.label },
                selected = DuckStyle.Glasmio,
                onSelected = onSelect,
                height = 40.dp,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
public fun GlassToggle(checked: Boolean, onCheckedChange: (Boolean) -> Unit) {
    GlasmioBackdropHost(sampledColor = DuckTheme.palette.groupedSurface, modifier = Modifier.size(64.dp, 44.dp)) {
        GlasmioSwitch(checked, onCheckedChange, modifier = Modifier.align(androidx.compose.ui.Alignment.Center))
    }
}

@Composable
public fun GlassGroup(content: @Composable ColumnScope.() -> Unit) {
    GlasmioGroupedList(content = content)
}

@Composable
public fun GlassRow(
    headline: String,
    modifier: Modifier,
    onClick: (() -> Unit)?,
    enabled: Boolean,
    leadingContent: (@Composable () -> Unit)?,
    supportingContent: (@Composable () -> Unit)?,
    trailingContent: (@Composable () -> Unit)?,
) {
    GlasmioListRow(
        titleContent = { Text(headline, style = MaterialTheme.typography.bodyLarge) },
        modifier = modifier,
        onClick = onClick,
        enabled = enabled,
        leading = leadingContent,
        subtitleContent = supportingContent?.let { subtitle ->
            @Composable {
                CompositionLocalProvider(LocalContentColor provides MaterialTheme.colorScheme.onSurfaceVariant) {
                    ProvideTextStyle(MaterialTheme.typography.bodySmall, content = subtitle)
                }
            }
        },
        trailing = trailingContent,
    )
}

@Composable
public fun GlassAction(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    primary: Boolean = true,
) {
    GlassContent {
        GlasmioBackdropHost(sampledColor = DuckTheme.palette.groupedSurface, modifier = modifier.height(48.dp).clip(CircleShape)) {
            GlasmioButton(
                onClick = onClick,
                enabled = enabled,
                modifier = Modifier.fillMaxWidth(),
                emphasis = if (primary) GlassEmphasis.Prominent else GlassEmphasis.Regular,
            ) {
                Text(
                    text = label,
                    color = if (enabled) LocalContentColor.current else MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.labelLarge,
                )
            }
        }
    }
}
