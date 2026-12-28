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

package com.eltavine.duckdetector.features.playintegrityfix.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixFailureKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixReport
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalSeverity
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixStage
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixImpactCopy

internal object PlayIntegrityFixImpactCopyMapper {

    fun map(report: PlayIntegrityFixReport): List<PlayIntegrityFixImpactCopy> {
        return when (report.stage) {
            PlayIntegrityFixStage.LOADING -> listOf(
                impact(
                    PlayIntegrityFixCopyKey.IMPACT_LOADING,
                    DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )

            PlayIntegrityFixStage.FAILED -> listOf(
                PlayIntegrityFixImpactCopy(
                    text = failedText(report),
                    status = DetectorStatus.info(InfoKind.ERROR),
                ),
            )

            PlayIntegrityFixStage.READY -> buildList {
                if (report.propertySignals.isNotEmpty()) {
                    add(
                        impact(
                            PlayIntegrityFixCopyKey.IMPACT_PROPERTIES,
                            if (report.propertySignals.any { it.severity == PlayIntegrityFixSignalSeverity.DANGER }) {
                                DetectorStatus.danger()
                            } else {
                                DetectorStatus.warning()
                            },
                        ),
                    )
                }
                if (report.consistencySignals.isNotEmpty()) {
                    add(
                        impact(
                            PlayIntegrityFixCopyKey.IMPACT_CONSISTENCY,
                            DetectorStatus.warning(),
                        ),
                    )
                }
                if (report.nativeSignals.isNotEmpty()) {
                    add(
                        impact(
                            PlayIntegrityFixCopyKey.IMPACT_NATIVE,
                            if (report.nativeSignals.any { it.severity == PlayIntegrityFixSignalSeverity.DANGER }) {
                                DetectorStatus.danger()
                            } else {
                                DetectorStatus.warning()
                            },
                        ),
                    )
                }
                if (isEmpty() && report.nativeAvailable) {
                    add(
                        impact(
                            PlayIntegrityFixCopyKey.IMPACT_CLEAN,
                            DetectorStatus.allClear(),
                        ),
                    )
                }
                if (!report.nativeAvailable) {
                    add(
                        impact(
                            PlayIntegrityFixCopyKey.IMPACT_NATIVE_UNAVAILABLE,
                            DetectorStatus.info(InfoKind.SUPPORT),
                        ),
                    )
                } else {
                    add(
                        impact(
                            PlayIntegrityFixCopyKey.IMPACT_CAUTION,
                            DetectorStatus.info(InfoKind.SUPPORT),
                        ),
                    )
                }
            }
        }
    }

    /** Fixed scanner failures localize; verbatim exception messages and missing text fall back safely. */
    private fun failedText(report: PlayIntegrityFixReport): UiText {
        if (report.failureKind == PlayIntegrityFixFailureKind.SCAN_FAILED) {
            return UiText.Message(PlayIntegrityFixCopyKey.IMPACT_FAILED)
        }
        return report.errorMessage?.let { UiText.Literal(it) }
            ?: UiText.Message(PlayIntegrityFixCopyKey.IMPACT_FAILED)
    }

    private fun impact(
        key: PlayIntegrityFixCopyKey,
        status: DetectorStatus,
    ): PlayIntegrityFixImpactCopy {
        return PlayIntegrityFixImpactCopy(
            text = UiText.Message(key),
            status = status,
        )
    }
}
