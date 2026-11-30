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

package com.eltavine.duckdetector.capability.earlypreload.data

import android.content.Intent
import android.os.Bundle

public enum class EarlyMountPreloadSource {
    NONE,
    INTENT,
    NATIVE,
}

public enum class EarlyMountPreloadSignal(
    public val key: String,
    public val label: String,
) {
    FUTILE_HIDE("FUTILE_HIDE", "FutileHide"),
    MNT_STRINGS("MNT_STRINGS", "MntStrings"),
    MNT_STRINGS_HISTORY("MNT_STRINGS_HISTORY", "Historical partition mount"),
    LIVE_MOUNT("LIVE_MOUNT", "Live mount evidence"),
    MOUNT_ID_GAP("MOUNT_ID_GAP", "MountIdGap"),
    MINOR_DEV_GAP("MINOR_DEV_GAP", "MinorDevGap"),
    PEER_GROUP_GAP("PEER_GROUP_GAP", "PeerGroupGap"),
}

public data class EarlyMountPreloadCapturedExtras(
    val hasRun: Boolean = false,
    val detected: Boolean = false,
    val detectionMethod: String = "",
    val details: String = "",
    val contextValid: Boolean = true,
    val futileHideDetected: Boolean = false,
    val mntStringsDetected: Boolean = false,
    val liveMountDetected: Boolean = false,
    val mntStringsStatus: String = "not_attempted",
    val mntStringsErrno: Int = 0,
    val mountIdGapDetected: Boolean = false,
    val minorDevGapDetected: Boolean = false,
    val peerGroupGapDetected: Boolean = false,
    val nsMntCtimeDeltaNs: Long = 0L,
    val mountInfoCtimeDeltaNs: Long = 0L,
    val mntStringsSource: String = "",
    val mntStringsTarget: String = "",
    val mntStringsFs: String = "",
    val liveMountSource: String = "",
    val liveMountTarget: String = "",
    val liveMountFs: String = "",
)

public data class EarlyMountPreloadResult(
    val hasRun: Boolean = false,
    val detected: Boolean = false,
    val detectionMethod: String = "",
    val details: String = "",
    val futileHideDetected: Boolean = false,
    val mntStringsDetected: Boolean = false,
    val liveMountDetected: Boolean = false,
    val mntStringsStatus: String = "not_attempted",
    val mntStringsErrno: Int = 0,
    val mountIdGapDetected: Boolean = false,
    val minorDevGapDetected: Boolean = false,
    val peerGroupGapDetected: Boolean = false,
    val nsMntCtimeDeltaNs: Long = 0L,
    val mountInfoCtimeDeltaNs: Long = 0L,
    val mntStringsSource: String = "",
    val mntStringsTarget: String = "",
    val mntStringsFs: String = "",
    val liveMountSource: String = "",
    val liveMountTarget: String = "",
    val liveMountFs: String = "",
    val findings: List<String> = emptyList(),
    val isContextValid: Boolean = false,
    val source: EarlyMountPreloadSource = EarlyMountPreloadSource.NONE,
) {
    val available: Boolean
        get() = hasRun

    val activeSignals: List<EarlyMountPreloadSignal>
        get() = buildList {
            if (futileHideDetected) {
                add(EarlyMountPreloadSignal.FUTILE_HIDE)
            }
            if (mntStringsDetected) {
                add(EarlyMountPreloadSignal.MNT_STRINGS)
            }
            if (mntStringsStatus == "historical_partition_absent") {
                add(EarlyMountPreloadSignal.MNT_STRINGS_HISTORY)
            }
            if (liveMountDetected) {
                add(EarlyMountPreloadSignal.LIVE_MOUNT)
            }
            if (mountIdGapDetected) {
                add(EarlyMountPreloadSignal.MOUNT_ID_GAP)
            }
            if (minorDevGapDetected) {
                add(EarlyMountPreloadSignal.MINOR_DEV_GAP)
            }
            if (peerGroupGapDetected) {
                add(EarlyMountPreloadSignal.PEER_GROUP_GAP)
            }
        }

    val findingCount: Int
        get() = activeSignals.size

    val hasDangerSignal: Boolean
        get() = mntStringsDetected || liveMountDetected || futileHideDetected ||
            mntStringsStatus == "historical_partition_absent"

    val hasWarningSignal: Boolean
        get() = false

    /** The TLS sample is only a negative control when a valid record was actually compared. */
    val historicalMountCoverageLimited: Boolean
        get() = mntStringsStatus == "not_attempted" || mntStringsStatus == "empty_or_invalid" || mntStringsStatus == "historical_other_record" ||
            mntStringsStatus.startsWith("unavailable_")

    public fun messagesFor(signal: EarlyMountPreloadSignal): List<String> {
        return findings.mapNotNull { finding ->
            val type = finding.substringBefore('|')
            if (type == signal.key) {
                finding.split('|').getOrNull(1)?.takeIf { it.isNotBlank() }
            } else {
                null
            }
        }
    }

    public fun normalize(): EarlyMountPreloadResult {
        val resolvedSignals = activeSignals
        val resolvedDetected = detected || resolvedSignals.isNotEmpty()
        val resolvedMethod = detectionMethod.ifBlank {
            resolvedSignals.joinToString(separator = ", ") { it.label }.ifBlank { "None" }
        }
        val resolvedDetails = details.ifBlank {
            when {
                !hasRun -> "Startup preload did not run."
                resolvedDetected -> "Startup preload detected: $resolvedMethod"
                else -> "Startup preload completed without anomalies."
            }
        }
        val resolvedFindings = if (findings.isNotEmpty()) {
            findings.map { finding ->
                val fields = finding.split('|')
                if (fields.size == 3 && fields[0] in setOf(
                    EarlyMountPreloadSignal.MOUNT_ID_GAP.key,
                    EarlyMountPreloadSignal.MINOR_DEV_GAP.key, EarlyMountPreloadSignal.PEER_GROUP_GAP.key,
                )) {
                    "${fields[0]}|${fields[1]}|INFO"
                } else if (fields.size == 3 && fields[0] in setOf(
                    EarlyMountPreloadSignal.FUTILE_HIDE.key, EarlyMountPreloadSignal.MNT_STRINGS_HISTORY.key,
                )) {
                    "${fields[0]}|${fields[1]}|DANGER"
                } else {
                    finding
                }
            }.distinct()
        } else {
            resolvedSignals.map {
                val severity = if (it == EarlyMountPreloadSignal.MNT_STRINGS ||
                    it == EarlyMountPreloadSignal.LIVE_MOUNT ||
                    it == EarlyMountPreloadSignal.FUTILE_HIDE ||
                    it == EarlyMountPreloadSignal.MNT_STRINGS_HISTORY
                ) "DANGER" else "INFO"
                "${it.key}|${it.label}|$severity"
            }
        }
        return copy(
            detected = resolvedDetected,
            detectionMethod = resolvedMethod,
            details = resolvedDetails,
            findings = resolvedFindings,
        )
    }

    public companion object {
        public const val KEY_HAS_RUN: String = "early_detection_has_run"
        public const val KEY_DETECTED: String = "early_detection_detected"
        public const val KEY_DETECTION_METHOD: String = "early_detection_method"
        public const val KEY_DETAILS: String = "early_detection_details"
        public const val KEY_CONTEXT_VALID: String = "early_preload_context_valid"
        public const val KEY_FUTILE_HIDE: String = "early_futile_hide"
        public const val KEY_MNT_STRINGS: String = "early_mnt_strings"
        public const val KEY_LIVE_MOUNT: String = "early_live_mount"
        public const val KEY_MNT_STRINGS_STATUS: String = "early_mnt_strings_status"
        public const val KEY_MNT_STRINGS_ERRNO: String = "early_mnt_strings_errno"
        public const val KEY_MOUNT_ID_GAP: String = "early_mount_id_gap"
        public const val KEY_MINOR_DEV_GAP: String = "early_minor_dev_gap"
        public const val KEY_PEER_GROUP_GAP: String = "early_peer_group_gap"
        public const val KEY_NS_MNT_CTIME_DELTA_NS: String = "early_ns_mnt_ctime_delta_ns"
        public const val KEY_MOUNTINFO_CTIME_DELTA_NS: String = "early_mountinfo_ctime_delta_ns"
        public const val KEY_MNT_STRINGS_SOURCE: String = "early_mnt_strings_source"
        public const val KEY_MNT_STRINGS_TARGET: String = "early_mnt_strings_target"
        public const val KEY_MNT_STRINGS_FS: String = "early_mnt_strings_fs"
        public const val KEY_LIVE_MOUNT_SOURCE: String = "early_live_mount_source"
        public const val KEY_LIVE_MOUNT_TARGET: String = "early_live_mount_target"
        public const val KEY_LIVE_MOUNT_FS: String = "early_live_mount_fs"

        public fun empty(source: EarlyMountPreloadSource = EarlyMountPreloadSource.NONE): EarlyMountPreloadResult {
            return EarlyMountPreloadResult(source = source)
        }

        public fun fromIntent(intent: Intent?): EarlyMountPreloadResult {
            return fromBundle(intent?.extras)
        }

        public fun fromBundle(bundle: Bundle?): EarlyMountPreloadResult {
            if (bundle == null) {
                return empty()
            }

            val inferredHasRun = bundle.getBoolean(KEY_HAS_RUN, false) ||
                    bundle.containsKey(KEY_DETECTED) ||
                    bundle.containsKey(KEY_DETECTION_METHOD) ||
                    bundle.containsKey(KEY_DETAILS) ||
                    bundle.containsKey(KEY_FUTILE_HIDE) ||
                    bundle.containsKey(KEY_MNT_STRINGS) ||
                    bundle.containsKey(KEY_MOUNT_ID_GAP) ||
                    bundle.containsKey(KEY_MINOR_DEV_GAP) ||
                    bundle.containsKey(KEY_PEER_GROUP_GAP)

            return fromCapturedExtras(
                EarlyMountPreloadCapturedExtras(
                    hasRun = inferredHasRun,
                    detected = bundle.getBoolean(KEY_DETECTED, false),
                    detectionMethod = bundle.getString(KEY_DETECTION_METHOD).orEmpty(),
                    details = bundle.getString(KEY_DETAILS).orEmpty(),
                    contextValid = if (bundle.containsKey(KEY_CONTEXT_VALID)) {
                        bundle.getBoolean(KEY_CONTEXT_VALID, false)
                    } else {
                        inferredHasRun
                    },
                    futileHideDetected = bundle.getBoolean(KEY_FUTILE_HIDE, false),
                    mntStringsDetected = bundle.getBoolean(KEY_MNT_STRINGS, false),
                    liveMountDetected = bundle.getBoolean(KEY_LIVE_MOUNT, false),
                    mntStringsStatus = bundle.getString(KEY_MNT_STRINGS_STATUS) ?: "not_attempted",
                    mntStringsErrno = bundle.getLong(KEY_MNT_STRINGS_ERRNO, 0L).toInt(),
                    mountIdGapDetected = bundle.getBoolean(KEY_MOUNT_ID_GAP, false),
                    minorDevGapDetected = bundle.getBoolean(KEY_MINOR_DEV_GAP, false),
                    peerGroupGapDetected = bundle.getBoolean(KEY_PEER_GROUP_GAP, false),
                    nsMntCtimeDeltaNs = bundle.getLong(KEY_NS_MNT_CTIME_DELTA_NS, 0L),
                    mountInfoCtimeDeltaNs = bundle.getLong(KEY_MOUNTINFO_CTIME_DELTA_NS, 0L),
                    mntStringsSource = bundle.getString(KEY_MNT_STRINGS_SOURCE).orEmpty(),
                    mntStringsTarget = bundle.getString(KEY_MNT_STRINGS_TARGET).orEmpty(),
                    mntStringsFs = bundle.getString(KEY_MNT_STRINGS_FS).orEmpty(),
                    liveMountSource = bundle.getString(KEY_LIVE_MOUNT_SOURCE).orEmpty(),
                    liveMountTarget = bundle.getString(KEY_LIVE_MOUNT_TARGET).orEmpty(),
                    liveMountFs = bundle.getString(KEY_LIVE_MOUNT_FS).orEmpty(),
                ),
            )
        }

        internal fun fromCapturedExtras(extras: EarlyMountPreloadCapturedExtras): EarlyMountPreloadResult {
            return EarlyMountPreloadResult(
                hasRun = extras.hasRun,
                detected = extras.detected,
                detectionMethod = extras.detectionMethod,
                details = extras.details,
                futileHideDetected = extras.futileHideDetected,
                mntStringsDetected = extras.mntStringsDetected,
                liveMountDetected = extras.liveMountDetected,
                mntStringsStatus = extras.mntStringsStatus,
                mntStringsErrno = extras.mntStringsErrno,
                mountIdGapDetected = extras.mountIdGapDetected,
                minorDevGapDetected = extras.minorDevGapDetected,
                peerGroupGapDetected = extras.peerGroupGapDetected,
                nsMntCtimeDeltaNs = extras.nsMntCtimeDeltaNs,
                mountInfoCtimeDeltaNs = extras.mountInfoCtimeDeltaNs,
                mntStringsSource = extras.mntStringsSource,
                mntStringsTarget = extras.mntStringsTarget,
                mntStringsFs = extras.mntStringsFs,
                liveMountSource = extras.liveMountSource,
                liveMountTarget = extras.liveMountTarget,
                liveMountFs = extras.liveMountFs,
                isContextValid = extras.contextValid,
                source = EarlyMountPreloadSource.INTENT,
            ).normalize()
        }

        internal fun fromCapturedValues(values: Map<String, Any?>): EarlyMountPreloadResult {
            val inferredHasRun = values.boolean(KEY_HAS_RUN) ||
                    values.containsKey(KEY_DETECTED) ||
                    values.containsKey(KEY_DETECTION_METHOD) ||
                    values.containsKey(KEY_DETAILS) ||
                    values.containsKey(KEY_FUTILE_HIDE) ||
                    values.containsKey(KEY_MNT_STRINGS) ||
                    values.containsKey(KEY_MOUNT_ID_GAP) ||
                    values.containsKey(KEY_MINOR_DEV_GAP) ||
                    values.containsKey(KEY_PEER_GROUP_GAP)

            return fromCapturedExtras(
                EarlyMountPreloadCapturedExtras(
                    hasRun = inferredHasRun,
                    detected = values.boolean(KEY_DETECTED),
                    detectionMethod = values.string(KEY_DETECTION_METHOD),
                    details = values.string(KEY_DETAILS),
                    contextValid = if (values.containsKey(KEY_CONTEXT_VALID)) {
                        values.boolean(KEY_CONTEXT_VALID)
                    } else {
                        inferredHasRun
                    },
                    futileHideDetected = values.boolean(KEY_FUTILE_HIDE),
                    mntStringsDetected = values.boolean(KEY_MNT_STRINGS),
                    liveMountDetected = values.boolean(KEY_LIVE_MOUNT),
                    mntStringsStatus = values.string(KEY_MNT_STRINGS_STATUS).ifBlank { "not_attempted" },
                    mntStringsErrno = values.long(KEY_MNT_STRINGS_ERRNO).toInt(),
                    mountIdGapDetected = values.boolean(KEY_MOUNT_ID_GAP),
                    minorDevGapDetected = values.boolean(KEY_MINOR_DEV_GAP),
                    peerGroupGapDetected = values.boolean(KEY_PEER_GROUP_GAP),
                    nsMntCtimeDeltaNs = values.long(KEY_NS_MNT_CTIME_DELTA_NS),
                    mountInfoCtimeDeltaNs = values.long(KEY_MOUNTINFO_CTIME_DELTA_NS),
                    mntStringsSource = values.string(KEY_MNT_STRINGS_SOURCE),
                    mntStringsTarget = values.string(KEY_MNT_STRINGS_TARGET),
                    mntStringsFs = values.string(KEY_MNT_STRINGS_FS),
                    liveMountSource = values.string(KEY_LIVE_MOUNT_SOURCE),
                    liveMountTarget = values.string(KEY_LIVE_MOUNT_TARGET),
                    liveMountFs = values.string(KEY_LIVE_MOUNT_FS),
                ),
            )
        }

        private fun Map<String, Any?>.boolean(key: String): Boolean {
            val value = this[key] ?: return false
            return when (value) {
                is Boolean -> value
                is Number -> value.toInt() != 0
                is String -> value.equals("true", ignoreCase = true) || value == "1"
                else -> false
            }
        }

        private fun Map<String, Any?>.long(key: String): Long {
            val value = this[key] ?: return 0L
            return when (value) {
                is Long -> value
                is Int -> value.toLong()
                is Number -> value.toLong()
                is String -> value.toLongOrNull() ?: 0L
                else -> 0L
            }
        }

        private fun Map<String, Any?>.string(key: String): String {
            return (this[key] as? String).orEmpty()
        }
    }
}
