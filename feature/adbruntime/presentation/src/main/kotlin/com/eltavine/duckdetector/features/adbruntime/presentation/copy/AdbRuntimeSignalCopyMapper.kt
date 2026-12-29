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

package com.eltavine.duckdetector.features.adbruntime.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.adbruntime.domain.AdbFindingKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeFinding
import com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeDetailRowCopy

internal object AdbRuntimeSignalCopyMapper {

    fun map(findings: List<AdbRuntimeFinding>): List<AdbRuntimeDetailRowCopy> =
        findings.map(::mapFinding)

    fun mapFinding(finding: AdbRuntimeFinding): AdbRuntimeDetailRowCopy {
        val detail = when (finding.kind) {
            AdbFindingKind.INIT_STOPPED_WITH_ADB_PROTOCOL -> finding.endpoint?.let { endpoint ->
                listOf(
                    copyText(
                        AdbRuntimeCopyKey.DETAIL_FINDING_PROTOCOL_ENDPOINT,
                        TextArg.Nested(serviceKindText(endpoint.serviceKind)),
                        TextArg.Literal("${endpoint.address}:${endpoint.port}"),
                        TextArg.Nested(responseKindText(endpoint.responseKind)),
                    ),
                )
            } ?: listOf(copyText(AdbRuntimeCopyKey.DETAIL_FINDING_PROTOCOL_UNCONFIRMED))
            AdbFindingKind.INIT_STOPPED_WITH_ADB_INIT_SOCKET ->
                listOf(copyText(AdbRuntimeCopyKey.DETAIL_FINDING_INIT_SOCKET))
            AdbFindingKind.INIT_STOPPED_WITH_ADB_JDWP_SOCKET ->
                listOf(copyText(AdbRuntimeCopyKey.DETAIL_FINDING_JDWP_SOCKET))
        }
        return AdbRuntimeDetailRowCopy(
            label = findingKindText(finding.kind),
            value = copyText(AdbRuntimeCopyKey.VALUE_CONTRADICTION),
            status = DetectorStatus.danger(),
            detail = detail,
        )
    }
}
