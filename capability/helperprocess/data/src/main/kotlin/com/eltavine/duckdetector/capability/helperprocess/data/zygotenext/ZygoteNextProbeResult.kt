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

package com.eltavine.duckdetector.capability.helperprocess.data.zygotenext

public enum class ZygoteNextProbeState {
    UNSUPPORTED,
    UNAVAILABLE,
    READY,
}

public data class ZygoteNextMountMarker(
    public val labels: List<String>,
    public val mountPoint: String,
    public val mountRoot: String,
    public val fileSystemType: String,
    public val source: String,
    public val rawLine: String,
) {
    public val dangerous: Boolean
        get() = labels.any { it != DEBUG_RAMDISK_LABEL }

    public companion object {
        public const val DEBUG_RAMDISK_LABEL: String = "debug_ramdisk"
    }
}

public data class ZygoteNextProcessSnapshot(
    public val available: Boolean = false,
    public val pid: Int = 0,
    public val parentPid: Int = 0,
    public val uid: Int = 0,
    public val mountNamespaceInode: Long = 0L,
    public val rootPropagation: String = "",
    public val rootMountId: Long = 0L,
    public val minimumMountId: Long = 0L,
    public val maximumMountId: Long = 0L,
    public val mountCount: Int = 0,
    public val mountIdsByPoint: Map<String, Long> = emptyMap(),
    public val markers: List<ZygoteNextMountMarker> = emptyList(),
    public val suiMountLines: List<String>? = null,
    public val errorDetail: String = "",
)

public data class ZygoteNextSuiMountSnapshot(
    public val uid: Int,
    public val lines: List<String>,
    public val complete: Boolean,
)

public data class ZygoteNextProbeResult(
    public val state: ZygoteNextProbeState,
    public val sdkInt: Int,
    public val mainProcess: ZygoteNextProcessSnapshot = ZygoteNextProcessSnapshot(),
    public val isolatedProcess: ZygoteNextProcessSnapshot = ZygoteNextProcessSnapshot(),
    public val suiMountSnapshot: ZygoteNextSuiMountSnapshot? = null,
    public val errorDetail: String = "",
) {
    public companion object {
        public fun unsupported(sdkInt: Int): ZygoteNextProbeResult {
            return ZygoteNextProbeResult(
                state = ZygoteNextProbeState.UNSUPPORTED,
                sdkInt = sdkInt,
                errorDetail = "Zygote next native services require Android 17 (API 37).",
            )
        }

        public fun unavailable(
            sdkInt: Int,
            detail: String,
            mainProcess: ZygoteNextProcessSnapshot = ZygoteNextProcessSnapshot(),
        ): ZygoteNextProbeResult {
            return ZygoteNextProbeResult(
                state = ZygoteNextProbeState.UNAVAILABLE,
                sdkInt = sdkInt,
                mainProcess = mainProcess,
                errorDetail = detail,
            )
        }
    }
}
