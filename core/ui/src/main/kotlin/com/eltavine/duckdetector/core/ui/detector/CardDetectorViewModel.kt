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

import android.os.SystemClock
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.eltavine.duckdetector.core.detector.Detector
import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.core.evidence.ScanEpoch
import com.eltavine.duckdetector.core.report.DetectorHeadline
import com.eltavine.duckdetector.core.report.DetectorReport
import com.eltavine.duckdetector.core.scan.DetectorSummary
import com.eltavine.duckdetector.core.scan.ScanSessionRunner
import com.eltavine.duckdetector.core.scan.integrity.CardAuditOutcome
import com.eltavine.duckdetector.core.scan.integrity.IntegrityCheckOutcome
import com.eltavine.duckdetector.core.scan.integrity.PackedVerdict
import com.eltavine.duckdetector.core.scan.integrity.VerdictClaim
import com.eltavine.duckdetector.core.scan.integrity.VerdictConsistencyVerifier
import com.eltavine.duckdetector.core.scan.integrity.VerdictSealPort
import com.eltavine.duckdetector.core.scan.integrity.isMismatch
import com.eltavine.duckdetector.core.scan.summarize
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.withContext

/** The card a detector session shows, and whether its latest scan has finished. */
internal data class CardDetectorState<M : DetectorHeadline>(
    val ready: Boolean,
    val cardModel: M,
    val claim: VerdictClaim? = null,
    val audit: CardAuditOutcome? = null,
)

/**
 * Holds one detector's card across configuration changes and runs its scans.
 *
 * It starts scanning when created. While a scan runs it shows the card for the detector's loading
 * report, and [ScanSessionRunner] makes sure only the newest scan publishes its card.
 */
internal class CardDetectorViewModel<R : Any, M : DetectorHeadline>(
    private val detector: Detector<R, M>,
    private val scanner: DetectorScanner<R>,
    initialScan: ScanEpoch,
    private val auditCard: CardAudit,
    private val sealPort: VerdictSealPort = VerdictSealPort.Unavailable,
    private val clockNanos: () -> Long = SystemClock::elapsedRealtimeNanos,
) : ViewModel() {

    private var nextEpoch: ScanEpoch? = initialScan

    private val _state = MutableStateFlow(
        CardDetectorState(ready = false, cardModel = detector.describe(detector.loadingReport())),
    )
    val state: StateFlow<CardDetectorState<M>> = _state.asStateFlow()

    val summary: StateFlow<DetectorSummary> = state
        .map { it.summary() }
        .stateIn(viewModelScope, SharingStarted.Eagerly, state.value.summary())

    private val scans = ScanSessionRunner(viewModelScope)

    init {
        rescan()
    }

    fun rescan() {
        val epoch = nextEpoch ?: ScanEpoch.begin(clockNanos())
        nextEpoch = null
        scans.launch(
            begin = {
                val loading = detector.loadingReport()
                _state.value = CardDetectorState(ready = false, cardModel = detector.describe(loading))
            },
            collect = {
                sealPort.beginEpoch(epoch.id)
                val report = withContext(epoch) { scanner.scan() }
                val domainPacked = detector.packedDomainVerdict(report)
                val model = detector.describe(report)
                val exported = detector.export(model)
                val claim = VerdictConsistencyVerifier.sealAndBuildClaim(
                    detectorKey = detector.id.value,
                    epoch = epoch,
                    status = model.status,
                    exportedReport = exported,
                    sealPort = sealPort,
                    expectedPackedVerdict = domainPacked,
                )
                val auditOutcome = auditCard.inspect(
                    listOf(
                        model.javaClass,
                        CardDetectorViewModel::class.java,
                        DetectorSummary::class.java,
                        DetectorReport::class.java,
                    ),
                )
                CardDetectorState(ready = true, cardModel = model, claim = claim, audit = auditOutcome)
            },
            publish = { _state.value = it },
        )
    }

    fun report(): DetectorReport {
        val snapshot = state.value
        val exported = detector.export(snapshot.cardModel)
        val claim = snapshot.claim
        val mismatchBlock = if (claim != null) {
            val statusMismatch =
                !VerdictConsistencyVerifier.isCoreContractsConsistent() ||
                    PackedVerdict.fromStatus(snapshot.cardModel.status) != claim.packedVerdict
            val exportOutcome = VerdictConsistencyVerifier.verifyExport(
                claim = claim,
                exportedReport = exported,
                sealPort = sealPort,
                excludeBlock = null,
            )
            val effectiveMismatch = when {
                statusMismatch -> IntegrityCheckOutcome.MISMATCH_STATUS
                exportOutcome.isMismatch() -> exportOutcome
                else -> null
            }
            effectiveMismatch?.let(::integrityMismatchBlock)
        } else {
            null
        }
        val auditBlock = snapshot.audit?.reportBlock
        val extraBlocks = buildList {
            if (auditBlock != null) add(auditBlock)
            if (mismatchBlock != null) add(mismatchBlock)
        }
        if (extraBlocks.isEmpty()) return exported
        return DetectorReport(
            title = exported.title,
            verdict = exported.verdict,
            severity = exported.severity,
            quickFacts = exported.quickFacts,
            blocks = exported.blocks + extraBlocks,
        )
    }

    private fun CardDetectorState<M>.summary(): DetectorSummary {
        val auditFlagged = audit?.hasArtObservation == true
        val stackMismatch = audit?.hasStackMismatch == true
        val base = cardModel.summarize(detector.id, ready)
        if (!ready || claim == null) {
            return if (auditFlagged || stackMismatch) {
                base.copy(
                    integrityOutcome = IntegrityCheckOutcome.AUDIT_REVIEW,
                    auditFlagged = auditFlagged,
                    stackMismatch = stackMismatch,
                )
            } else {
                base
            }
        }
        val candidate = base.copy(
            claim = claim,
            auditFlagged = auditFlagged,
            stackMismatch = stackMismatch,
        )
        val outcome = VerdictConsistencyVerifier.verifySummary(candidate, sealPort)
        return candidate.copy(integrityOutcome = outcome)
    }

    companion object {
        fun <R : Any, M : DetectorHeadline> factory(
            detector: Detector<R, M>,
            initialScan: ScanEpoch,
            auditCard: CardAudit,
            sealPort: VerdictSealPort = VerdictSealPort.Unavailable,
            createScanner: () -> DetectorScanner<R>,
        ): ViewModelProvider.Factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T =
                CardDetectorViewModel(detector, createScanner(), initialScan, auditCard, sealPort) as T
        }
    }
}
