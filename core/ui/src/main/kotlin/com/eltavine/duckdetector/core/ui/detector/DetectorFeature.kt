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

package com.eltavine.duckdetector.core.ui.detector

import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.evidence.ScanEpoch
import com.eltavine.duckdetector.core.report.DetectorReport
import com.eltavine.duckdetector.core.report.DeviceReport
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.core.report.ReportRow
import com.eltavine.duckdetector.core.scan.DetectorSummary
import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import kotlinx.coroutines.flow.StateFlow

/** Typed ranking for merging shared scan-level audit rows without string matching. */
public enum class AuditRowSeverity {
    CLEAN,
    UNAVAILABLE,
    INCONCLUSIVE,
    REVIEW,
}

/** Shared runtime audit rows paired with typed per-label severity ranks. */
public data class SharedAuditReport(
    public val block: ReportBlock.Rows,
    public val severities: Map<String, AuditRowSeverity> = emptyMap(),
)

/**
 * Diagnostic rows produced by an app-owned card integrity audit and whether review is flagged.
 * [block] / [needsReview] are scoped strictly to the card-specific classes; [sharedReport] /
 * [sharedNeedsReview] carry process- or scan-wide observations reported once per scan.
 */
public class CardAuditResult(
    public val block: ReportBlock.Rows,
    public val needsReview: Boolean = false,
    public val sharedReport: SharedAuditReport? = null,
    public val sharedNeedsReview: Boolean = false,
)

/** An app-owned diagnostic attached to the exported card, independent of its verdict. */
public fun interface CardAudit {
    /**
     * Called from the main dispatcher. Offload blocking work and report failures as rows.
     * [auditedClasses] are card-specific classes; [sharedClasses] belong to the shared pipeline.
     */
    public suspend fun inspect(
        auditedClasses: List<Class<*>>,
        sharedClasses: List<Class<*>>,
    ): CardAuditResult
}

/**
 * Combines shared scan-level audit reports across sessions into a single block,
 * keeping the highest typed [AuditRowSeverity] per row label.
 */
public fun mergeSharedAuditReports(reports: List<SharedAuditReport>): ReportBlock.Rows? {
    if (reports.isEmpty()) return null
    val merged = linkedMapOf<String, Pair<ReportRow, AuditRowSeverity>>()
    for (report in reports) {
        for (row in report.block.rows) {
            val severity = report.severities[row.label] ?: AuditRowSeverity.CLEAN
            val previous = merged[row.label]
            if (previous == null || severity > previous.second) {
                merged[row.label] = row to severity
            }
        }
    }
    return ReportBlock.Rows(reports.first().block.title, merged.values.map { it.first })
}

/**
 * A detector as the application composes it.
 *
 * This is the whole integration surface of a detector: the application's generated card list
 * collects every feature, and everything central (coordination, dashboard, export, notifications,
 * the startup policy and settings) works on sessions and consent cards, so adding or changing a
 * detector touches only that detector and its catalog entry.
 */
public interface DetectorFeature {
    public val id: DetectorId

    /** How the application asks for each of the detector's consents; most detectors have none. */
    public val consentCards: List<ConsentCard> get() = emptyList()

    /**
     * Bindings from this detector's presentation copy keys to its own translated resources.
     *
     * The application merges every feature's catalog into the one resolver it provides. Features
     * whose presentation still carries text directly have no keys and keep the empty catalog.
     */
    public val copyCatalog: AndroidCopyCatalog get() = AndroidCopyCatalog.Empty

    /**
     * Binds the detector's state holder to the current composition's owner. Sessions call
     * [auditCard] with card-specific and shared classes before publishing each completed scan.
     */
    @Composable
    public fun rememberSession(initialScan: ScanEpoch, auditCard: CardAudit): DetectorSession
}

@Stable
public interface DetectorSession {
    public val id: DetectorId

    /** Published summary of the current scan, observed by the scan coordinator. */
    public val summary: StateFlow<DetectorSummary>

    /** Latest shared runtime audit report recorded during this session's scan, for export rendering. */
    public fun sharedAudit(): SharedAuditReport? = null

    /** Export projection of the current scan. */
    public fun report(): DetectorReport

    public fun rescan()

    /** The detector's own dashboard card, including any dialogs it owns. */
    @Composable
    public fun Card()
}

/** The device specification shown under the detector cards and appended to exports. */
public interface DeviceProfileFeature {
    /**
     * Bindings from the device profile's presentation copy keys to its own translated resources.
     *
     * The application merges this catalog with the detector catalogs into the one resolver it
     * provides, so profiles need no separate resolver of their own.
     */
    public val copyCatalog: AndroidCopyCatalog get() = AndroidCopyCatalog.Empty

    @Composable
    public fun rememberSession(): DeviceProfileSession
}

@Stable
public interface DeviceProfileSession {
    public fun report(): DeviceReport

    @Composable
    public fun Card()
}
