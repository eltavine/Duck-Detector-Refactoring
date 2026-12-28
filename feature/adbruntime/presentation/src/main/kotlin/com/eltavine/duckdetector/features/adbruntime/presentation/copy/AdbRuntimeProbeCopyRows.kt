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
import com.eltavine.duckdetector.features.adbruntime.domain.AdbDaemonState
import com.eltavine.duckdetector.features.adbruntime.domain.AdbInitSocketSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbJdwpSocketSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsDetailNote
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsServiceKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProbeState
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeSample
import com.eltavine.duckdetector.features.adbruntime.domain.AdbSocketPresence
import com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeDetailRowCopy

internal fun infoCopyRow(
    labelKey: AdbRuntimeCopyKey,
    value: UiText,
    detail: List<UiText> = emptyList(),
): AdbRuntimeDetailRowCopy = AdbRuntimeDetailRowCopy(
    label = copyText(labelKey),
    value = value,
    status = DetectorStatus.info(InfoKind.SUPPORT),
    detail = detail,
)

internal fun initSocketCopyRow(sample: AdbRuntimeSample): AdbRuntimeDetailRowCopy {
    val socket = sample.initSocket
    val stopped = sample.properties.daemonState == AdbDaemonState.STOPPED
    val value = initSocketValue(socket, stopped)
    val note = socket.detailNote
    val detail = buildList {
        if (note != null) {
            add(initSocketDetailNoteText(note))
        } else {
            socket.detail?.takeIf { it.isNotBlank() }?.let { add(UiText.Literal(it)) }
        }
        if (stopped && socket.present == true) {
            add(copyText(AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_STOPPED))
        }
    }
    return AdbRuntimeDetailRowCopy(
        label = copyText(AdbRuntimeCopyKey.ROW_INIT_SOCKET),
        value = value,
        status = probeStatus(socket.state, socket.present == true),
        detail = detail,
    )
}

private fun initSocketValue(socket: AdbInitSocketSnapshot, stopped: Boolean): UiText = when (socket.state) {
    AdbProbeState.OBSERVED -> when {
        socket.presence == AdbSocketPresence.PRESENT_DENIED && stopped ->
            copyText(AdbRuntimeCopyKey.VALUE_PRESENT_INIT_STOPPED)
        socket.presence == AdbSocketPresence.PRESENT_DENIED ->
            copyText(AdbRuntimeCopyKey.VALUE_PRESENT_LABEL_DENIED)
        stopped -> copyText(AdbRuntimeCopyKey.VALUE_PRESENT_INIT_STOPPED)
        else -> copyText(AdbRuntimeCopyKey.VALUE_PRESENT)
    }
    AdbProbeState.NOT_OBSERVED -> copyText(AdbRuntimeCopyKey.VALUE_ABSENT)
    AdbProbeState.PERMISSION_REQUIRED -> copyText(AdbRuntimeCopyKey.VALUE_PERMISSION_REQUIRED)
    AdbProbeState.NOT_PROBED -> copyText(AdbRuntimeCopyKey.VALUE_NOT_PROBED)
    AdbProbeState.UNAVAILABLE -> copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
}

internal fun jdwpSocketCopyRow(socket: AdbJdwpSocketSnapshot): AdbRuntimeDetailRowCopy {
    val value = when (socket.abstract) {
        AdbProbeState.OBSERVED -> copyText(AdbRuntimeCopyKey.VALUE_PRESENT)
        AdbProbeState.NOT_OBSERVED -> copyText(AdbRuntimeCopyKey.VALUE_NOT_OBSERVED)
        else -> copyText(AdbRuntimeCopyKey.VALUE_NOT_OBSERVABLE)
    }
    val status = when (socket.abstract) {
        AdbProbeState.OBSERVED -> DetectorStatus.warning()
        AdbProbeState.NOT_OBSERVED -> DetectorStatus.allClear()
        else -> DetectorStatus.info(InfoKind.SUPPORT)
    }
    return AdbRuntimeDetailRowCopy(
        label = copyText(AdbRuntimeCopyKey.ROW_JDWP_CONTROL_SOCKET),
        value = value,
        status = status,
        detail = socket.detail?.let { listOf(UiText.Literal(it)) }.orEmpty(),
    )
}

internal fun usbRuntimeCopyRow(sample: AdbRuntimeSample): AdbRuntimeDetailRowCopy {
    val usb = sample.usb
    val value = when (usb.state) {
        AdbProbeState.OBSERVED, AdbProbeState.NOT_OBSERVED ->
            usb.functions.takeIf(Set<String>::isNotEmpty)?.joinToString(",")?.let(UiText::Literal)
                ?: copyText(AdbRuntimeCopyKey.VALUE_NO_FUNCTIONS)
        AdbProbeState.PERMISSION_REQUIRED -> copyText(AdbRuntimeCopyKey.VALUE_PERMISSION_REQUIRED)
        AdbProbeState.NOT_PROBED -> copyText(AdbRuntimeCopyKey.VALUE_NOT_PROBED)
        AdbProbeState.UNAVAILABLE -> copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
    }
    val connected = TextArg.Literal(usb.connected?.toString() ?: "?")
    val configured = TextArg.Literal(usb.configured?.toString() ?: "?")
    val note = usb.detailNote
    val rawDetail = usb.detail
    val detail = when {
        note != null -> copyText(
            AdbRuntimeCopyKey.DETAIL_USB_RUNTIME_WITH_RAW,
            connected,
            configured,
            TextArg.Nested(usbDetailNoteText(note)),
        )
        rawDetail != null -> copyText(
            AdbRuntimeCopyKey.DETAIL_USB_RUNTIME_WITH_RAW,
            connected,
            configured,
            TextArg.Literal(rawDetail),
        )
        else -> copyText(AdbRuntimeCopyKey.DETAIL_USB_RUNTIME, connected, configured)
    }
    return AdbRuntimeDetailRowCopy(
        label = copyText(AdbRuntimeCopyKey.ROW_USB_RUNTIME),
        value = value,
        status = probeStatus(usb.state, usb.adbFunctionEnabled),
        detail = listOf(detail),
    )
}

internal fun mdnsCopyRow(mdns: AdbMdnsSnapshot): AdbRuntimeDetailRowCopy {
    val value = when (mdns.state) {
        AdbProbeState.OBSERVED -> when (mdns.serviceKind) {
            AdbMdnsServiceKind.TLS_CONNECT -> copyText(AdbRuntimeCopyKey.VALUE_LOCAL_WIRELESS_TLS)
            AdbMdnsServiceKind.LEGACY_TCP -> copyText(AdbRuntimeCopyKey.VALUE_LOCAL_LEGACY_TCP)
            null -> copyText(AdbRuntimeCopyKey.VALUE_LOCAL_ADB_SERVICE)
        }
        AdbProbeState.NOT_OBSERVED -> copyText(AdbRuntimeCopyKey.VALUE_NOT_OBSERVED)
        AdbProbeState.PERMISSION_REQUIRED -> copyText(AdbRuntimeCopyKey.VALUE_PERMISSION_REQUIRED)
        AdbProbeState.NOT_PROBED -> copyText(AdbRuntimeCopyKey.VALUE_NOT_PROBED)
        AdbProbeState.UNAVAILABLE -> copyText(AdbRuntimeCopyKey.VALUE_UNAVAILABLE)
    }
    val note = mdns.detailNote
    val detail = buildList {
        if (mdns.address != null && mdns.port != null) {
            add(
                copyText(
                    AdbRuntimeCopyKey.DETAIL_MDNS_ENDPOINT,
                    TextArg.Literal("${mdns.address}:${mdns.port}"),
                    TextArg.Nested(protocolLabelText(mdns.protocol)),
                ),
            )
        }
        if (mdns.state == AdbProbeState.PERMISSION_REQUIRED) {
            add(copyText(AdbRuntimeCopyKey.DETAIL_MDNS_PERMISSION))
        }
        when {
            note == null -> mdns.detail?.takeIf { it.isNotBlank() }?.let { add(UiText.Literal(it)) }
            mdns.state == AdbProbeState.PERMISSION_REQUIRED &&
                note == AdbMdnsDetailNote.PermissionRequirement -> Unit
            else -> add(mdnsDetailNoteText(note))
        }
        val protocol = mdns.protocol
        protocol.detail?.takeIf { it.isNotBlank() }?.let { raw ->
            val protocolNote = protocol.detailNote
            val argument = if (protocolNote == null) {
                TextArg.Literal(raw)
            } else {
                TextArg.Nested(protocolDetailNoteText(protocolNote))
            }
            add(copyText(AdbRuntimeCopyKey.DETAIL_PROTOCOL_RAW, argument))
        }
    }
    val status = if (mdns.state == AdbProbeState.OBSERVED && !mdns.localServiceObserved) {
        DetectorStatus.info(InfoKind.SUPPORT)
    } else {
        probeStatus(mdns.state, mdns.localServiceObserved)
    }
    return AdbRuntimeDetailRowCopy(
        label = copyText(AdbRuntimeCopyKey.ROW_ADB_MDNS),
        value = value,
        status = status,
        detail = detail,
    )
}
