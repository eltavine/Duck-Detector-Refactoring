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
import com.eltavine.duckdetector.features.adbruntime.domain.AdbInitSocketDetailNote
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsDetailNote
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProtocolDetailNote
import com.eltavine.duckdetector.features.adbruntime.domain.AdbUnavailableNote
import com.eltavine.duckdetector.features.adbruntime.domain.AdbUsbDetailNote

/** Maps typed probe explanations to copy; evidence, paths, error codes and identifiers stay literal. */
internal fun usbDetailNoteText(note: AdbUsbDetailNote): UiText = when (note) {
    AdbUsbDetailNote.BROADCAST_UNAVAILABLE -> copyText(AdbRuntimeCopyKey.DETAIL_USB_BROADCAST_UNAVAILABLE)
    AdbUsbDetailNote.NO_STICKY_BROADCAST -> copyText(AdbRuntimeCopyKey.DETAIL_USB_NO_STICKY_BROADCAST)
}

internal fun initSocketDetailNoteText(note: AdbInitSocketDetailNote): UiText = when (note) {
    is AdbInitSocketDetailNote.Present -> copyText(
        AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_PRESENT,
        TextArg.Literal(note.socketPath),
        TextArg.Literal(note.evidence),
    )
    is AdbInitSocketDetailNote.PresentDenied -> copyText(
        AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_PRESENT_DENIED,
        TextArg.Literal(note.socketPath),
        TextArg.Literal(note.evidence),
    )
    is AdbInitSocketDetailNote.Absent -> copyText(
        AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_ABSENT,
        TextArg.Literal(note.evidence),
    )
    is AdbInitSocketDetailNote.DirectoryDenied -> copyText(
        AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_DIRECTORY_DENIED,
        TextArg.Literal(note.directory),
        TextArg.Literal(note.evidence),
    )
    is AdbInitSocketDetailNote.Unknown -> copyText(
        AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_UNKNOWN,
        TextArg.Literal(note.evidence),
    )
}

internal fun protocolDetailNoteText(note: AdbProtocolDetailNote): UiText = when (note) {
    AdbProtocolDetailNote.INVALID_ENDPOINT -> copyText(AdbRuntimeCopyKey.DETAIL_PROTOCOL_INVALID_ENDPOINT)
    AdbProtocolDetailNote.TIMEOUT -> copyText(AdbRuntimeCopyKey.DETAIL_PROTOCOL_TIMEOUT)
    AdbProtocolDetailNote.CLOSED_EARLY -> copyText(AdbRuntimeCopyKey.DETAIL_PROTOCOL_CLOSED_EARLY)
    AdbProtocolDetailNote.INCOMPLETE_HANDSHAKE -> copyText(AdbRuntimeCopyKey.DETAIL_PROTOCOL_INCOMPLETE_HANDSHAKE)
    AdbProtocolDetailNote.PROBE_UNAVAILABLE -> copyText(AdbRuntimeCopyKey.DETAIL_PROTOCOL_PROBE_UNAVAILABLE)
    AdbProtocolDetailNote.INVALID_HEADER -> copyText(AdbRuntimeCopyKey.DETAIL_PROTOCOL_INVALID_HEADER)
    AdbProtocolDetailNote.INVALID_CHECKSUM -> copyText(AdbRuntimeCopyKey.DETAIL_PROTOCOL_INVALID_CHECKSUM)
    AdbProtocolDetailNote.AUTH_TOKEN_RESPONSE -> copyText(AdbRuntimeCopyKey.DETAIL_PROTOCOL_AUTH_TOKEN_RESPONSE)
    AdbProtocolDetailNote.CONNECT_RESPONSE -> copyText(AdbRuntimeCopyKey.DETAIL_PROTOCOL_CONNECT_RESPONSE)
    AdbProtocolDetailNote.START_TLS_RESPONSE -> copyText(AdbRuntimeCopyKey.DETAIL_PROTOCOL_START_TLS_RESPONSE)
    AdbProtocolDetailNote.UNEXPECTED_PACKET -> copyText(AdbRuntimeCopyKey.DETAIL_PROTOCOL_UNEXPECTED_PACKET)
}

internal fun mdnsDetailNoteText(note: AdbMdnsDetailNote): UiText = when (note) {
    AdbMdnsDetailNote.PermissionRequirement -> copyText(AdbRuntimeCopyKey.DETAIL_MDNS_PERMISSION)
    AdbMdnsDetailNote.NsdManagerUnavailable -> copyText(AdbRuntimeCopyKey.DETAIL_MDNS_NSD_UNAVAILABLE)
    is AdbMdnsDetailNote.BrowseFailed -> when (val reason = note.reason) {
        null -> copyText(
            AdbRuntimeCopyKey.DETAIL_MDNS_BROWSE_FAILED_NO_REASON,
            TextArg.Literal(note.serviceType),
        )
        else -> copyText(
            AdbRuntimeCopyKey.DETAIL_MDNS_BROWSE_FAILED,
            TextArg.Literal(note.serviceType),
            TextArg.Literal(reason),
        )
    }
    is AdbMdnsDetailNote.DiscoveryStartFailed -> copyText(
        AdbRuntimeCopyKey.DETAIL_MDNS_DISCOVERY_START_FAILED,
        TextArg.Literal(note.serviceType),
        TextArg.Literal(note.errorCode.toString()),
    )
    is AdbMdnsDetailNote.ResolveFailed -> {
        val errorCode = note.errorCode
        val message = note.message
        when {
            errorCode != null -> copyText(
                AdbRuntimeCopyKey.DETAIL_MDNS_RESOLVE_FAILED_CODE,
                TextArg.Literal(note.serviceType),
                TextArg.Literal(errorCode.toString()),
            )
            message != null -> copyText(
                AdbRuntimeCopyKey.DETAIL_MDNS_RESOLVE_FAILED_MESSAGE,
                TextArg.Literal(note.serviceType),
                TextArg.Literal(message),
            )
            else -> copyText(
                AdbRuntimeCopyKey.DETAIL_MDNS_RESOLVE_FAILED_NO_REASON,
                TextArg.Literal(note.serviceType),
            )
        }
    }
    is AdbMdnsDetailNote.NoLocalService -> when (val secondary = note.secondary) {
        null -> copyText(
            AdbRuntimeCopyKey.DETAIL_MDNS_NO_LOCAL_SINGLE,
            TextArg.Literal(note.primary),
        )
        else -> copyText(
            AdbRuntimeCopyKey.DETAIL_MDNS_NO_LOCAL_MULTIPLE,
            TextArg.Literal(note.primary),
            TextArg.Literal(secondary),
        )
    }
}

internal fun unavailableDetailNoteText(note: AdbUnavailableNote): UiText = when (note) {
    AdbUnavailableNote.NO_OBSERVABLE_SOURCE -> copyText(AdbRuntimeCopyKey.DETAIL_NO_OBSERVABLE_SOURCE)
}

/** Typed copy owns fixed explanations; raw canonical text stays only for evidence or unknown input. */
internal fun unavailableDetailText(note: AdbUnavailableNote?, raw: String?): UiText? =
    note?.let(::unavailableDetailNoteText) ?: raw?.let(UiText::Literal)
