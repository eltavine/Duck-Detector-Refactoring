package com.eltavine.duckdetector.features.mount.ui.card

import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountTree
import androidx.compose.material.icons.rounded.CrisisAlert
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.ui.components.DetectorCardFrame
import com.eltavine.duckdetector.core.ui.components.DetectorDetailRowBlock
import com.eltavine.duckdetector.core.ui.components.DetectorFact
import com.eltavine.duckdetector.core.ui.components.DetectorFactPairsRow
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.DetectorSectionFrame
import com.eltavine.duckdetector.core.ui.components.DetectorSectionGroup
import com.eltavine.duckdetector.core.ui.components.DuckIcon
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.core.ui.copyPlainTextToClipboard
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.rememberStatusAppearance
import com.eltavine.duckdetector.features.mount.presentation.copy.MountCopyKey
import com.eltavine.duckdetector.features.mount.presentation.model.MountCardCopy
import com.eltavine.duckdetector.features.mount.presentation.model.MountCardModel
import com.eltavine.duckdetector.features.mount.presentation.model.MountDetailRowCopy
import com.eltavine.duckdetector.features.mount.presentation.model.MountImpactItemCopy
import com.eltavine.duckdetector.features.mount.ui.R
import com.eltavine.duckdetector.core.ui.R as CoreUiR

@Composable
internal fun MountDetectorCard(model: MountCardModel, modifier: Modifier = Modifier) {
    val copy = requireNotNull(model.copy) { "MountCardModel.copy is required for localized rendering" }
    val title = copy.title.resolve()
    val subtitle = copy.subtitle.resolve()
    val verdict = copy.verdict.resolve()
    val summary = copy.summary.resolve()
    CompositionLocalProvider(LocalDetectorCopyScope provides DetectorCopyScope.Resolved) {
        DetectorCardFrame(
            title = title,
            subtitle = subtitle,
            status = model.status,
            verdict = verdict,
            summary = summary,
            leadingIcon = Icons.Rounded.Storage,
            modifier = modifier,
            headerFacts = { MountHeaderFacts(copy) },
        ) {
            DetectorSectionGroup {
                item(visible = copy.procMountViewRows.isNotEmpty()) {
                    MountDetailSection(R.string.mount_section_isolated_process, Icons.Rounded.AccountTree, copy.procMountViewRows)
                }
                item(visible = copy.artifactRows.isNotEmpty()) {
                    MountDetailSection(R.string.mount_section_root_artifacts, Icons.Rounded.FolderOpen, copy.artifactRows)
                }
                item(visible = copy.runtimeRows.isNotEmpty()) {
                    MountDetailSection(R.string.mount_section_runtime_mounts, Icons.Rounded.Storage, copy.runtimeRows)
                }
                item(visible = copy.filesystemRows.isNotEmpty()) {
                    MountDetailSection(R.string.mount_section_filesystem, Icons.Rounded.Memory, copy.filesystemRows)
                }
                item(visible = copy.consistencyRows.isNotEmpty()) {
                    MountDetailSection(R.string.mount_section_namespace_consistency, Icons.Rounded.AccountTree, copy.consistencyRows)
                }
                item(visible = copy.impactItems.isNotEmpty()) {
                    MountImpactSection(copy.impactItems)
                }
                item(visible = copy.methodRows.isNotEmpty()) {
                    MountDetailSection(R.string.mount_section_detection_methods, Icons.Rounded.Search, copy.methodRows)
                }
                item(visible = copy.scanRows.isNotEmpty()) {
                    MountDetailSection(R.string.mount_section_scan_summary, Icons.Rounded.Info, copy.scanRows, showDivider = false)
                }
            }
        }
    }
}

@Composable
private fun MountHeaderFacts(copy: MountCardCopy) {
    val facts = copy.headerFacts
    if (facts.size != 4) return
    DetectorFactPairsRow(
        topStart = DetectorFact(facts[0].label.resolve(), facts[0].value.resolve(), facts[0].status),
        bottomStart = DetectorFact(facts[1].label.resolve(), facts[1].value.resolve(), facts[1].status),
        topEnd = DetectorFact(facts[2].label.resolve(), facts[2].value.resolve(), facts[2].status),
        bottomEnd = DetectorFact(facts[3].label.resolve(), facts[3].value.resolve(), facts[3].status),
    )
}

@Composable
private fun MountDetailSection(
    titleRes: Int,
    icon: ImageVector,
    rows: List<MountDetailRowCopy>,
    showDivider: Boolean = true,
) {
    DetectorSectionFrame(
        title = stringResource(titleRes),
        icon = icon,
        severity = highestSectionSeverity(rows.map { it.status }),
        showDivider = showDivider,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(0.dp)) {
            rows.forEachIndexed { index, row ->
                MountDetailRow(row)
                if (index < rows.lastIndex) DetectorHairline()
            }
        }
    }
}

@Composable
private fun MountDetailRow(row: MountDetailRowCopy) {
    val context = LocalContext.current
    val clipboardLabel = stringResource(R.string.mount_diagnostic_clipboard_label)
    val copiedToast = stringResource(CoreUiR.string.tee_diagnostic_copied_toast)
    val copyText = row.hiddenCopyText
    val rowModifier = if (copyText != null) {
        Modifier.combinedClickable(
            interactionSource = remember { MutableInteractionSource() },
            indication = null,
            onClick = {},
            onDoubleClick = { copyPlainTextToClipboard(context, clipboardLabel, copyText, copiedToast) },
        )
    } else Modifier
    DetectorDetailRowBlock(
        label = row.label.resolve(),
        value = row.value.resolve(),
        status = row.status,
        modifier = rowModifier,
        detail = row.detail?.resolve(),
        detailMonospace = row.detailMonospace,
    )
}

@Composable
private fun MountImpactSection(items: List<MountImpactItemCopy>) {
    DetectorSectionFrame(
        title = stringResource(R.string.mount_section_impact),
        icon = Icons.Rounded.CrisisAlert,
        severity = highestSectionSeverity(items.map { it.status }),
        showDivider = false,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            items.forEach { MountImpactRow(it) }
        }
    }
}

@Composable
private fun MountImpactRow(item: MountImpactItemCopy) {
    val appearance = rememberStatusAppearance(item.status)
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        DuckIcon(
            imageVector = appearance.icon,
            contentDescription = null,
            tint = appearance.iconTint,
            modifier = Modifier.size(16.dp),
        )
        WrapSafeText(
            text = item.text.resolve(),
            modifier = Modifier.fillMaxWidth(),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
