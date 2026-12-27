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
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbFindingKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsServiceKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProbeState
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProtocolResponseKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProtocolSnapshot

internal fun copyText(key: AdbRuntimeCopyKey, vararg args: TextArg): UiText =
    UiText.Message(key, args.toList())

internal fun copyPlural(key: AdbRuntimeCopyKey, count: Long, vararg args: TextArg): UiText =
    UiText.Plural(key, count, args.toList())

internal fun observationStatus(active: Boolean?): DetectorStatus = when (active) {
    true -> DetectorStatus.warning()
    false -> DetectorStatus.allClear()
    null -> DetectorStatus.info(InfoKind.SUPPORT)
}

internal fun probeStatus(state: AdbProbeState, active: Boolean): DetectorStatus = when (state) {
    AdbProbeState.OBSERVED, AdbProbeState.NOT_OBSERVED -> observationStatus(active)
    AdbProbeState.UNAVAILABLE -> DetectorStatus.info(InfoKind.ERROR)
    AdbProbeState.PERMISSION_REQUIRED, AdbProbeState.NOT_PROBED -> DetectorStatus.info(InfoKind.SUPPORT)
}

internal fun enabledText(enabled: Boolean?): UiText = when (enabled) {
    true -> copyText(AdbRuntimeCopyKey.VALUE_ENABLED)
    false -> copyText(AdbRuntimeCopyKey.VALUE_DISABLED)
    null -> copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
}

internal fun findingKindText(kind: AdbFindingKind): UiText = when (kind) {
    AdbFindingKind.INIT_STOPPED_WITH_ADB_PROTOCOL -> copyText(AdbRuntimeCopyKey.LABEL_FINDING_PROTOCOL)
    AdbFindingKind.INIT_STOPPED_WITH_ADB_INIT_SOCKET -> copyText(AdbRuntimeCopyKey.LABEL_FINDING_INIT_SOCKET)
    AdbFindingKind.INIT_STOPPED_WITH_ADB_JDWP_SOCKET -> copyText(AdbRuntimeCopyKey.LABEL_FINDING_JDWP)
}

internal fun serviceKindText(kind: AdbMdnsServiceKind): UiText = when (kind) {
    AdbMdnsServiceKind.LEGACY_TCP -> copyText(AdbRuntimeCopyKey.LABEL_LEGACY_ADB)
    AdbMdnsServiceKind.TLS_CONNECT -> copyText(AdbRuntimeCopyKey.LABEL_TLS_CONNECT)
}

internal fun responseKindText(kind: AdbProtocolResponseKind): UiText = when (kind) {
    AdbProtocolResponseKind.AUTH_TOKEN -> copyText(AdbRuntimeCopyKey.LABEL_RESPONSE_AUTH_TOKEN)
    AdbProtocolResponseKind.CONNECT -> copyText(AdbRuntimeCopyKey.LABEL_RESPONSE_CONNECT)
    AdbProtocolResponseKind.START_TLS -> copyText(AdbRuntimeCopyKey.LABEL_RESPONSE_START_TLS)
}

internal fun protocolLabelText(protocol: AdbProtocolSnapshot): UiText {
    val response = protocol.responseKind
    if (protocol.confirmed && response != null) return responseKindText(response)
    return when (protocol.state) {
        AdbProbeState.OBSERVED -> copyText(AdbRuntimeCopyKey.VALUE_CONFIRMED)
        AdbProbeState.NOT_OBSERVED -> copyText(AdbRuntimeCopyKey.VALUE_NOT_CONFIRMED)
        AdbProbeState.UNAVAILABLE -> copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE_LOWER)
        AdbProbeState.PERMISSION_REQUIRED -> copyText(AdbRuntimeCopyKey.VALUE_PERMISSION_REQUIRED_LOWER)
        AdbProbeState.NOT_PROBED -> copyText(AdbRuntimeCopyKey.VALUE_NOT_PROBED_LOWER)
    }
}
