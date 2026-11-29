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

package com.eltavine.duckdetector.features.zygisk.data.native

import com.eltavine.duckdetector.core.native.NativePayloadCodec
import com.eltavine.duckdetector.core.native.NativePayloadContract
import com.eltavine.duckdetector.core.native.NativeSnapshotCollector
import com.eltavine.duckdetector.features.zygisk.domain.IsolatedReadprocState
import com.eltavine.duckdetector.features.zygisk.domain.SystemPtraceObservation

internal class SystemPtraceNativeBridge(
    private val collector: NativeSnapshotCollector = NativeSnapshotCollector.Default,
) {
    // Only the isolated service calls this entry point
    fun collectPayload(zygotePid: Int): String = collector.collect(
        readPayload = { nativeCollectSnapshot(zygotePid) },
        parse = { it },
        unavailable = { "FAILURE=" + NativePayloadCodec.encodeValue(it.explain("I/O probe unavailable")) },
    )

    private external fun nativeCollectSnapshot(zygotePid: Int): String

    companion object {
        fun parse(raw: String): SystemPtraceObservation {
            val fields = raw.lineSequence().filter { '=' in it }
                .associate { it.substringBefore('=') to NativePayloadCodec.decodeValue(it.substringAfter('=')) }
            fields["FAILURE"]?.let { return SystemPtraceObservation(requested = true, error = it) }
            NativePayloadContract.requireKeys(raw, "API", "ZYGOTE_PID", "READPROC", "CALIBRATION_THREADS", "CALIBRATION",
                "CALIBRATION_OK", "BASE0", "BASE1", "TRACED0", "TRACED1", "INIT0", "INIT1", "ZYGOTE0", "ZYGOTE1", "ERROR")
            fun rounds(key: String) = listOf(fields.getValue(key + "0").toLong(), fields.getValue(key + "1").toLong())
            return SystemPtraceObservation(
                requested = true,
                api = fields.getValue("API").toInt(),
                collected = true,
                zygotePid = fields.getValue("ZYGOTE_PID").toInt(),
                readproc = when (fields.getValue("READPROC")) {
                    "0" -> IsolatedReadprocState.UNKNOWN
                    "1" -> IsolatedReadprocState.PRESENT
                    "2" -> IsolatedReadprocState.MISSING
                    else -> throw IllegalArgumentException("Invalid readproc state")
                },
                calibrationConfirmed = NativePayloadCodec.decodeFlag(fields["CALIBRATION_OK"]),
                calibrationThreads = fields.getValue("CALIBRATION_THREADS").toInt(),
                calibrationReads = fields.getValue("CALIBRATION").toLong(),
                baseline = rounds("BASE"),
                tracedControl = rounds("TRACED"),
                initReads = rounds("INIT"),
                zygoteReads = rounds("ZYGOTE"),
                error = fields.getValue("ERROR"),
            )
        }
    }
}
