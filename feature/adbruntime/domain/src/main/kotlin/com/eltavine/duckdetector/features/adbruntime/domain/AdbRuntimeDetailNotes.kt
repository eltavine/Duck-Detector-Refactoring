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

package com.eltavine.duckdetector.features.adbruntime.domain

/**
 * Fixed explanations that used to live only in probe detail strings, typed beside the canonical
 * English field so localization never has to parse probe prose. Raw exception messages, errno
 * labels, paths and identifiers remain in the canonical detail fields and are passed verbatim.
 */
enum class AdbUsbDetailNote {
    BROADCAST_UNAVAILABLE,
    NO_STICKY_BROADCAST,
}

sealed interface AdbMdnsDetailNote {
    data object PermissionRequirement : AdbMdnsDetailNote
    data object NsdManagerUnavailable : AdbMdnsDetailNote
    data class BrowseFailed(val serviceType: String, val reason: String?) : AdbMdnsDetailNote
    data class DiscoveryStartFailed(val serviceType: String, val errorCode: Int) : AdbMdnsDetailNote
    data class ResolveFailed(
        val serviceType: String,
        val errorCode: Int?,
        val message: String?,
    ) : AdbMdnsDetailNote
    data class NoLocalService(val primary: String, val secondary: String? = null) : AdbMdnsDetailNote
}

sealed interface AdbInitSocketDetailNote {
    data class Present(val socketPath: String, val evidence: String) : AdbInitSocketDetailNote
    data class PresentDenied(val socketPath: String, val evidence: String) : AdbInitSocketDetailNote
    data class Absent(val evidence: String) : AdbInitSocketDetailNote
    data class DirectoryDenied(val directory: String, val evidence: String) : AdbInitSocketDetailNote
    data class Unknown(val evidence: String) : AdbInitSocketDetailNote
}

enum class AdbProtocolDetailNote {
    INVALID_ENDPOINT,
    TIMEOUT,
    CLOSED_EARLY,
    INCOMPLETE_HANDSHAKE,
    PROBE_UNAVAILABLE,
    INVALID_HEADER,
    INVALID_CHECKSUM,
    AUTH_TOKEN_RESPONSE,
    CONNECT_RESPONSE,
    START_TLS_RESPONSE,
    UNEXPECTED_PACKET,
}

enum class AdbUnavailableNote {
    NO_OBSERVABLE_SOURCE,
}
