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

package com.eltavine.duckdetector.capability.selinuxpolicy.data

import com.eltavine.duckdetector.core.native.NativePayloadCodec
import com.eltavine.duckdetector.core.native.NativePayloadContract

public enum class SelinuxIsolatedProbeState {
    COMPLETE,
    UNSUPPORTED,
    TRACED,
    UNAVAILABLE,
}

public enum class SelinuxIsolatedEnforceState {
    NOT_READ,
    ZERO,
    NONZERO,
    UNREADABLE,
    UNPARSEABLE,
}

/** Raw collection from the isolated_app carrier; consumers decide whether any observation is evidence. */
public data class SelinuxIsolatedProbeSnapshot(
    val available: Boolean = false,
    val state: SelinuxIsolatedProbeState = SelinuxIsolatedProbeState.UNAVAILABLE,
    val uid: Int = -1,
    val context: String = "",
    val tracerPid: Int = -1,
    val dataDir: String = "",
    val statRet: Int = -1,
    val statErrno: Int = 0,
    val enforceState: SelinuxIsolatedEnforceState = SelinuxIsolatedEnforceState.NOT_READ,
    val enforceValue: Int? = null,
    val reason: String? = null,
) {
    public companion object {
        private val REQUIRED_KEYS = arrayOf(
            "AVAILABLE", "STATE", "UID", "CONTEXT", "TRACER_PID", "DATA_DIR",
            "STAT_RET", "STAT_ERRNO", "ENFORCE_STATE", "ENFORCE_VALUE",
        )

        public fun parse(raw: String): SelinuxIsolatedProbeSnapshot {
            if (raw.isBlank()) return SelinuxIsolatedProbeSnapshot()
            NativePayloadContract.requireKeys(raw, *REQUIRED_KEYS)
            val fields = raw.lineSequence()
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .mapNotNull { line ->
                    val separator = line.indexOf('=')
                    if (separator <= 0) null else line.take(separator) to line.drop(separator + 1)
                }
                .toMap()
            return SelinuxIsolatedProbeSnapshot(
                available = NativePayloadCodec.decodeFlag(fields["AVAILABLE"]),
                state = SelinuxIsolatedProbeState.entries.firstOrNull { it.name == fields["STATE"] }
                    ?: SelinuxIsolatedProbeState.UNAVAILABLE,
                uid = fields["UID"]?.toIntOrNull() ?: -1,
                context = fields["CONTEXT"]?.let(NativePayloadCodec::decodeValue).orEmpty(),
                tracerPid = fields["TRACER_PID"]?.toIntOrNull() ?: -1,
                dataDir = fields["DATA_DIR"]?.let(NativePayloadCodec::decodeValue).orEmpty(),
                statRet = fields["STAT_RET"]?.toIntOrNull() ?: -1,
                statErrno = fields["STAT_ERRNO"]?.toIntOrNull() ?: 0,
                enforceState = SelinuxIsolatedEnforceState.entries
                    .firstOrNull { it.name == fields["ENFORCE_STATE"] }
                    ?: SelinuxIsolatedEnforceState.NOT_READ,
                enforceValue = fields["ENFORCE_VALUE"]?.toIntOrNull()?.takeIf { it >= 0 },
                reason = fields["REASON"]?.let(NativePayloadCodec::decodeValue)?.takeIf { it.isNotEmpty() },
            )
        }
    }
}
