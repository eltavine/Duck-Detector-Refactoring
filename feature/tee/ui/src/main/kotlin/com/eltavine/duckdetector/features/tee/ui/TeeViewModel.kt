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

package com.eltavine.duckdetector.features.tee.ui

import android.os.SystemClock
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.core.evidence.ScanEpoch
import com.eltavine.duckdetector.core.report.DetectorReport
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.core.scan.DetectorSummary
import com.eltavine.duckdetector.core.scan.ScanSessionRunner
import com.eltavine.duckdetector.core.scan.summarize
import com.eltavine.duckdetector.core.ui.detector.CardAudit
import com.eltavine.duckdetector.core.ui.detector.CardAuditResult
import com.eltavine.duckdetector.core.ui.detector.SharedAuditReport
import com.eltavine.duckdetector.features.tee.detector.TeeDetector
import com.eltavine.duckdetector.features.tee.domain.TeeReport
import com.eltavine.duckdetector.features.tee.domain.TeeScanStage
import com.eltavine.duckdetector.features.tee.presentation.TeeCardModelMapper
import com.eltavine.duckdetector.features.tee.presentation.TeeUiStage
import com.eltavine.duckdetector.features.tee.presentation.TeeUiState
import com.eltavine.duckdetector.features.tee.presentation.model.TeeCardModel
import com.eltavine.duckdetector.features.tee.presentation.model.TeeFooterActionId
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext

class TeeViewModel(
    private val repository: DetectorScanner<TeeReport>,
    private val mapper: TeeCardModelMapper = TeeCardModelMapper(),
    initialScan: ScanEpoch? = null,
    private val auditCard: CardAudit? = null,
    private val clockNanos: () -> Long = SystemClock::elapsedRealtimeNanos,
    private val mapCard: (TeeReport, Boolean) -> TeeCardModel = { report, expanded ->
        mapper.map(report, expanded)
    },
) : ViewModel() {

    private data class TeeCombinedState(
        val uiState: TeeUiState,
        val audit: CardAuditResult? = null,
        val domainVerdict: Int = 0,
    )

    private data class TeeScanPublication(
        val report: TeeReport,
        val audit: CardAuditResult?,
        val domainVerdict: Int,
    )

    private var nextEpoch: ScanEpoch? = initialScan

    private val _combined = MutableStateFlow(
        TeeCombinedState(
            uiState = TeeUiState(
                stage = TeeUiStage.LOADING,
                report = TeeReport.loading(),
                cardModel = mapCard(TeeReport.loading(), false),
            ),
        ),
    )

    val uiState: StateFlow<TeeUiState> = _combined
        .map { it.uiState }
        .stateIn(viewModelScope, SharingStarted.Eagerly, _combined.value.uiState)

    val summary: StateFlow<DetectorSummary> = _combined
        .map {
            it.uiState.cardModel
                .summarize(TeeDetector.id, ready = it.uiState.stage != TeeUiStage.LOADING)
                .copy(domainVerdict = it.domainVerdict)
        }
        .stateIn(
            viewModelScope,
            SharingStarted.Eagerly,
            _combined.value.uiState.cardModel
                .summarize(TeeDetector.id, ready = _combined.value.uiState.stage != TeeUiStage.LOADING)
                .copy(domainVerdict = _combined.value.domainVerdict),
        )

    private val scans = ScanSessionRunner(viewModelScope)

    init {
        rescan()
    }

    fun onExpandedChange(expanded: Boolean) {
        _combined.update { current ->
            val state = current.uiState
            if (state.cardModel.isExpanded == expanded) current
            else current.copy(uiState = state.copy(cardModel = state.cardModel.copy(isExpanded = expanded)))
        }
    }

    fun onFooterAction(actionId: TeeFooterActionId) {
        when (actionId) {
            TeeFooterActionId.RESCAN -> rescan()
            TeeFooterActionId.DETAILS -> _combined.update { it.copy(uiState = it.uiState.copy(showDetailsDialog = true)) }
            TeeFooterActionId.CERTIFICATES -> _combined.update { it.copy(uiState = it.uiState.copy(showCertificatesDialog = true)) }
        }
    }

    fun dismissDetails() {
        _combined.update { it.copy(uiState = it.uiState.copy(showDetailsDialog = false)) }
    }

    fun dismissCertificates() {
        _combined.update { it.copy(uiState = it.uiState.copy(showCertificatesDialog = false)) }
    }

    fun rescan() {
        val epoch = nextEpoch ?: ScanEpoch.begin(clockNanos())
        nextEpoch = null
        scans.launch(
            begin = {
                val expanded = _combined.value.uiState.cardModel.isExpanded
                val loading = TeeReport.loading()
                _combined.update { current ->
                    current.copy(
                        uiState = current.uiState.copy(
                            stage = TeeUiStage.LOADING,
                            report = loading,
                            cardModel = mapCard(loading, expanded),
                        ),
                        audit = null,
                        domainVerdict = 0,
                    )
                }
            },
            collect = {
                val report = withContext(epoch) { repository.scan() }
                val domainVerdict = TeeDetector.packedDomainVerdict(report)
                val expanded = _combined.value.uiState.cardModel.isExpanded
                val cardModel = mapCard(report, expanded)
                val audit = withContext(epoch) {
                    auditCard?.inspect(
                        auditedClasses = listOf(cardModel.javaClass),
                        sharedClasses = listOf(
                            TeeViewModel::class.java,
                            DetectorSummary::class.java,
                            DetectorReport::class.java,
                        ),
                    )
                }
                TeeScanPublication(report = report, audit = audit, domainVerdict = domainVerdict)
            },
            publish = { publication ->
                val stage = when {
                    publication.report.stage == TeeScanStage.FAILED -> TeeUiStage.FAILED
                    else -> TeeUiStage.READY
                }
                _combined.update { current ->
                    current.copy(
                        uiState = current.uiState.copy(
                            stage = stage,
                            report = publication.report,
                            cardModel = mapCard(publication.report, current.uiState.cardModel.isExpanded),
                        ),
                        audit = publication.audit,
                        domainVerdict = publication.domainVerdict,
                    )
                }
            },
        )
    }

    fun sharedAudit(): SharedAuditReport? = _combined.value.audit?.sharedReport

    fun exportReport(): DetectorReport {
        val snapshot = _combined.value
        val exported = TeeDetector.export(snapshot.uiState.cardModel)
        val audit = snapshot.audit?.block ?: return exported
        return DetectorReport(
            title = exported.title,
            verdict = exported.verdict,
            severity = exported.severity,
            quickFacts = exported.quickFacts,
            blocks = exported.blocks + audit,
        )
    }

    companion object {
        fun factory(
            initialScan: ScanEpoch? = null,
            auditCard: CardAudit? = null,
            createScanner: () -> DetectorScanner<TeeReport>,
        ): ViewModelProvider.Factory {
            return object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T {
                    return TeeViewModel(
                        repository = createScanner(),
                        initialScan = initialScan,
                        auditCard = auditCard,
                    ) as T
                }
            }
        }
    }
}
