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


package com.eltavine.duckdetector.features.selinux.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.FactCheck
import androidx.compose.material.icons.automirrored.rounded.MenuBook
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.CrisisAlert
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.ui.components.DetectorCardFrame
import com.eltavine.duckdetector.core.ui.components.DetectorDetailRowBlock
import com.eltavine.duckdetector.core.ui.components.DetectorFact
import com.eltavine.duckdetector.core.ui.components.DetectorFactPairsRow
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.DetectorImpactRow
import com.eltavine.duckdetector.core.ui.components.DetectorSectionFrame
import com.eltavine.duckdetector.core.ui.components.DetectorSectionGroup
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxSectionCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxCardCopy
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxCardModel
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxHeaderFact
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxHeaderFactCopy
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxImpactCopy
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxRowCopy
import com.eltavine.duckdetector.features.selinux.presentation.copy.SelinuxUiCopyKey

@Composable
internal fun SelinuxDetectorCard(
    model: SelinuxCardModel,
    modifier: Modifier = Modifier,
) {
    val copy = requireNotNull(model.copy) { "SELinux card model must carry typed copy" }
    val title = copy.title.resolve()
    val subtitle = copy.subtitle.map { it.resolve() }.joinToString("\n")
    val verdict = copy.verdict.resolve()
    val summary = copy.summary.map { it.resolve() }.joinToString("\n\n")
    val stateTitle = selSectionTitle(SelinuxSectionCopyKey.SECURITY_STATE)
    val impactTitle = selSectionTitle(SelinuxSectionCopyKey.IMPACT)
    val methodsTitle = selSectionTitle(SelinuxSectionCopyKey.DETECTION_METHODS)
    val policyTitle = selSectionTitle(SelinuxSectionCopyKey.POLICY_ANALYSIS)
    val auditTitle = selSectionTitle(SelinuxSectionCopyKey.AUDIT_INTEGRITY)
    val deviceTitle = selSectionTitle(SelinuxSectionCopyKey.DEVICE_INFO)
    val referenceTitle = selSectionTitle(SelinuxSectionCopyKey.REFERENCE)
    val hasAfterState = copy.impactItems.isNotEmpty() || copy.methodRows.isNotEmpty() ||
        copy.policyRows.isNotEmpty() || copy.policyNotes.isNotEmpty() ||
        copy.auditRows.isNotEmpty() || copy.auditNotes.isNotEmpty() ||
        copy.deviceRows.isNotEmpty() || copy.references.isNotEmpty()
    val hasAfterImpact = copy.methodRows.isNotEmpty() || copy.policyRows.isNotEmpty() ||
        copy.policyNotes.isNotEmpty() || copy.auditRows.isNotEmpty() || copy.auditNotes.isNotEmpty() ||
        copy.deviceRows.isNotEmpty() || copy.references.isNotEmpty()
    val hasAfterMethods = copy.policyRows.isNotEmpty() || copy.policyNotes.isNotEmpty() ||
        copy.auditRows.isNotEmpty() || copy.auditNotes.isNotEmpty() ||
        copy.deviceRows.isNotEmpty() || copy.references.isNotEmpty()
    val hasAfterPolicy = copy.auditRows.isNotEmpty() || copy.auditNotes.isNotEmpty() ||
        copy.deviceRows.isNotEmpty() || copy.references.isNotEmpty()
    val hasAfterAudit = copy.deviceRows.isNotEmpty() || copy.references.isNotEmpty()
    CompositionLocalProvider(LocalDetectorCopyScope provides DetectorCopyScope.Resolved) {
        DetectorCardFrame(
            title = title,
            subtitle = subtitle,
            status = model.status,
            verdict = verdict,
            summary = summary,
            leadingIcon = Icons.Rounded.Security,
            modifier = modifier,
            headerFacts = { SelinuxCollapsedOverview(copy) },
        ) {
            DetectorSectionGroup {
                item(visible = copy.stateRows.isNotEmpty()) {
                    SelinuxDetailSection(
                        title = stateTitle,
                        icon = Icons.Rounded.AdminPanelSettings,
                        rows = copy.stateRows,
                        showDivider = hasAfterState,
                    )
                }
                item(visible = copy.impactItems.isNotEmpty()) {
                    SelinuxImpactSection(
                        title = impactTitle,
                        icon = Icons.Rounded.CrisisAlert,
                        items = copy.impactItems,
                        showDivider = hasAfterImpact,
                    )
                }
                item(visible = copy.methodRows.isNotEmpty()) {
                    SelinuxDetailSection(
                        title = methodsTitle,
                        icon = Icons.Rounded.Search,
                        rows = copy.methodRows,
                        showDivider = hasAfterMethods,
                    )
                }
                item(visible = copy.policyRows.isNotEmpty() || copy.policyNotes.isNotEmpty()) {
                    SelinuxPolicySection(
                        title = policyTitle,
                        rows = copy.policyRows,
                        notes = copy.policyNotes,
                        showDivider = hasAfterPolicy,
                    )
                }
                item(visible = copy.auditRows.isNotEmpty() || copy.auditNotes.isNotEmpty()) {
                    SelinuxPolicySection(
                        title = auditTitle,
                        icon = Icons.AutoMirrored.Rounded.FactCheck,
                        rows = copy.auditRows,
                        notes = copy.auditNotes,
                        showDivider = hasAfterAudit,
                    )
                }
                item(visible = copy.deviceRows.isNotEmpty()) {
                    SelinuxDetailSection(
                        title = deviceTitle,
                        icon = Icons.Rounded.Info,
                        rows = copy.deviceRows,
                        showDivider = copy.references.isNotEmpty(),
                    )
                }
                item(visible = copy.references.isNotEmpty()) {
                    DetectorSectionFrame(
                        title = referenceTitle,
                        icon = Icons.AutoMirrored.Rounded.MenuBook,
                        showDivider = false,
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            copy.references.forEach { reference ->
                                WrapSafeText(
                                    text = reference.resolve(),
                                    modifier = Modifier.fillMaxWidth(),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun selSectionTitle(key: SelinuxSectionCopyKey): String =
    UiText.Message(SelinuxUiCopyKey(key), emptyList()).resolve()

@Composable
private fun SelinuxCollapsedOverview(copy: SelinuxCardCopy) {
    val mode = copy.headerFacts.firstOrNull { it.fact == SelinuxHeaderFact.MODE } ?: return
    val policy = copy.headerFacts.firstOrNull { it.fact == SelinuxHeaderFact.POLICY } ?: return
    val audit = copy.headerFacts.firstOrNull { it.fact == SelinuxHeaderFact.AUDIT } ?: return
    val context = copy.headerFacts.firstOrNull { it.fact == SelinuxHeaderFact.CONTEXT } ?: return
    DetectorFactPairsRow(
        topStart = mode.asDetectorFact(),
        bottomStart = policy.asDetectorFact(),
        topEnd = audit.asDetectorFact(),
        bottomEnd = context.asDetectorFact(),
    )
}

@Composable
private fun SelinuxHeaderFactCopy.asDetectorFact() =
    DetectorFact(label = label.resolve(), value = value.resolve(), status = status)

@Composable
private fun SelinuxDetailSection(
    title: String,
    icon: ImageVector,
    rows: List<SelinuxRowCopy>,
    showDivider: Boolean = true,
) {
    DetectorSectionFrame(
        title = title,
        icon = icon,
        severity = highestSectionSeverity(rows.map { it.status }),
        showDivider = showDivider,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(0.dp)) {
            rows.forEachIndexed { index, row ->
                SelinuxDetailRow(row = row)
                if (index < rows.lastIndex) DetectorHairline()
            }
        }
    }
}

@Composable
private fun SelinuxDetailRow(row: SelinuxRowCopy) {
    DetectorDetailRowBlock(
        label = row.label.resolve(),
        value = row.value.resolve(),
        status = row.status,
        detail = row.detail.takeIf { it.isNotEmpty() }?.map { it.resolve() }?.joinToString("\n\n"),
    )
}

@Composable
private fun SelinuxPolicySection(
    title: String,
    rows: List<SelinuxRowCopy>,
    notes: List<SelinuxImpactCopy>,
    showDivider: Boolean,
    icon: ImageVector = Icons.Rounded.Policy,
) {
    DetectorSectionFrame(
        title = title,
        icon = icon,
        severity = highestSectionSeverity(rows.map { it.status } + notes.map { it.status }),
        showDivider = showDivider,
    ) {
        if (rows.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(0.dp)) {
                rows.forEachIndexed { index, row ->
                    SelinuxDetailRow(row = row)
                    if (index < rows.lastIndex) DetectorHairline()
                }
            }
        }
        if (notes.isNotEmpty()) {
            if (rows.isNotEmpty()) DetectorHairline()
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                notes.forEach { note -> SelinuxImpactRow(item = note) }
            }
        }
    }
}

@Composable
private fun SelinuxImpactSection(
    title: String,
    icon: ImageVector,
    items: List<SelinuxImpactCopy>,
    showDivider: Boolean = true,
) {
    DetectorSectionFrame(
        title = title,
        icon = icon,
        severity = highestSectionSeverity(items.map { it.status }),
        showDivider = showDivider,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            items.forEach { item -> SelinuxImpactRow(item = item) }
        }
    }
}

@Composable
private fun SelinuxImpactRow(item: SelinuxImpactCopy) {
    DetectorImpactRow(status = item.status, text = item.text.resolve())
}
