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

internal object SelinuxIsolatedProbePayloadCodec {

    fun encode(snapshot: SelinuxIsolatedProbeSnapshot): String {
        return buildString {
            append("AVAILABLE=").append(if (snapshot.available) '1' else '0').append('\n')
            append("STATE=").append(snapshot.state.name).append('\n')
            append("UID=").append(snapshot.uid).append('\n')
            append("CONTEXT=").append(NativePayloadCodec.encodeValue(snapshot.context)).append('\n')
            append("TRACER_PID=").append(snapshot.tracerPid).append('\n')
            append("DATA_DIR=").append(NativePayloadCodec.encodeValue(snapshot.dataDir)).append('\n')
            append("STAT_RET=").append(snapshot.statRet).append('\n')
            append("STAT_ERRNO=").append(snapshot.statErrno).append('\n')
            append("ENFORCE_STATE=").append(snapshot.enforceState.name).append('\n')
            append("ENFORCE_VALUE=").append(snapshot.enforceValue ?: -1).append('\n')
            snapshot.reason?.takeIf { it.isNotEmpty() }?.let {
                append("REASON=").append(NativePayloadCodec.encodeValue(it)).append('\n')
            }
        }
    }
}
