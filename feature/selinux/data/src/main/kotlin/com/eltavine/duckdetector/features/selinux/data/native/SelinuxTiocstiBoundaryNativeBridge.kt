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

package com.eltavine.duckdetector.features.selinux.data.native

import com.eltavine.duckdetector.core.native.NativePayloadCodec
import com.eltavine.duckdetector.core.native.NativePayloadContract
import com.eltavine.duckdetector.core.native.NativeSnapshotCollector

internal enum class SelinuxTiocstiBoundaryState { COMPLETE, UNAVAILABLE, TRACED, UNSUPPORTED }

internal data class SelinuxTiocstiBoundarySnapshot(
    val state: SelinuxTiocstiBoundaryState = SelinuxTiocstiBoundaryState.UNAVAILABLE,
    val uid: Int = -1,
    val context: String = "",
    val tracerPid: Int = -1,
    val ptmxOpenErrno: Int = -1,
    val ptn: Int = -1,
    val tiocgptnErrno: Int = -1,
    val tiocsptlckErrno: Int = -1,
    val ptsOpenErrno: Int = -1,
    val tiocstiRet: Int = -1,
    val tiocstiErrno: Int = 0,
    val reason: String? = null,
)

internal open class SelinuxTiocstiBoundaryNativeBridge(
    private val collector: NativeSnapshotCollector = NativeSnapshotCollector.Default,
) {

    open fun collectSnapshot(): SelinuxTiocstiBoundarySnapshot = collector.collect(
        readPayload = ::nativeCollectTiocstiBoundary,
        parse = ::parse,
        unavailable = { status ->
            SelinuxTiocstiBoundarySnapshot(
                reason = status.explain("TIOCSTI boundary probe unavailable"),
            )
        },
    )

    internal fun parse(raw: String): SelinuxTiocstiBoundarySnapshot {
        NativePayloadContract.requireKeys(
            raw, "STATE", "UID", "CONTEXT", "TRACER_PID", "PTMX_OPEN_ERRNO", "PTN",
            "TIOCGPTN_ERRNO", "TIOCSPTLCK_ERRNO", "PTS_OPEN_ERRNO", "TIOCSTI_RET", "TIOCSTI_ERRNO",
        )
        val fields = raw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .mapNotNull { line ->
                val separator = line.indexOf('=')
                if (separator <= 0) null else line.take(separator) to line.drop(separator + 1)
            }
            .toMap()
        val state = when (fields["STATE"]) {
            "COMPLETE" -> SelinuxTiocstiBoundaryState.COMPLETE
            "UNAVAILABLE" -> SelinuxTiocstiBoundaryState.UNAVAILABLE
            "TRACED" -> SelinuxTiocstiBoundaryState.TRACED
            "UNSUPPORTED" -> SelinuxTiocstiBoundaryState.UNSUPPORTED
            else -> error("Unexpected TIOCSTI boundary state")
        }
        return SelinuxTiocstiBoundarySnapshot(
            state = state,
            uid = fields.getValue("UID").toInt(),
            context = NativePayloadCodec.decodeValue(fields.getValue("CONTEXT")),
            tracerPid = fields.getValue("TRACER_PID").toInt(),
            ptmxOpenErrno = fields.getValue("PTMX_OPEN_ERRNO").toInt(),
            ptn = fields.getValue("PTN").toInt(),
            tiocgptnErrno = fields.getValue("TIOCGPTN_ERRNO").toInt(),
            tiocsptlckErrno = fields.getValue("TIOCSPTLCK_ERRNO").toInt(),
            ptsOpenErrno = fields.getValue("PTS_OPEN_ERRNO").toInt(),
            tiocstiRet = fields.getValue("TIOCSTI_RET").toInt(),
            tiocstiErrno = fields.getValue("TIOCSTI_ERRNO").toInt(),
            reason = fields["REASON"]?.let(NativePayloadCodec::decodeValue)?.takeIf { it.isNotEmpty() },
        )
    }

    private external fun nativeCollectTiocstiBoundary(): String
}
