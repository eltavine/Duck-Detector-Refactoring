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

package com.eltavine.duckdetector.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import com.eltavine.duckdetector.core.evidence.ScanEpoch
import com.eltavine.duckdetector.core.scan.integrity.ConsistencyReport
import com.eltavine.duckdetector.integrity.CardIntegrityAudit
import com.eltavine.duckdetector.integrity.NativeIntegritySealStrip
import com.eltavine.duckdetector.integrity.NativeVerdictSealPort

/** Bundles app-owned integrity audit and native witness seal wiring for the dashboard shell. */
internal class AppIntegrityWiring(
    val audit: CardIntegrityAudit,
    val sealPort: NativeVerdictSealPort,
) {
    fun sealExport(
        reportUtf8: ByteArray,
        epochId: Long,
        integrity: ConsistencyReport,
    ): ByteArray = sealPort.appendExportEnvelope(reportUtf8, epochId, integrity)
}

@Composable
internal fun rememberAppIntegrityWiring(initialScan: ScanEpoch): AppIntegrityWiring {
    val wiring = remember {
        AppIntegrityWiring(
            audit = CardIntegrityAudit(),
            sealPort = NativeVerdictSealPort(),
        )
    }
    remember(initialScan, wiring.sealPort) {
        wiring.sealPort.beginEpoch(initialScan.id)
    }
    return wiring
}

@Composable
internal fun AppIntegritySealStrip(
    wiring: AppIntegrityWiring,
    epochId: Long,
    integrity: ConsistencyReport,
) {
    NativeIntegritySealStrip(
        sealPort = wiring.sealPort,
        epochId = epochId,
        integrity = integrity,
    )
}
