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

package com.eltavine.duckdetector.features.mount.data.native

import android.os.Environment
import com.eltavine.duckdetector.core.native.NativePayloadCodec
import com.eltavine.duckdetector.core.native.NativePayloadContract
import com.eltavine.duckdetector.core.native.NativeSnapshotCollector
import com.eltavine.duckdetector.features.mount.domain.MountAnonymousDeviceState
import com.eltavine.duckdetector.features.mount.domain.MountCopyJoin
import com.eltavine.duckdetector.features.mount.domain.MountCopyPart
import com.eltavine.duckdetector.features.mount.domain.MountCopyPartKind

open class MountNativeBridge(
    private val collector: NativeSnapshotCollector = NativeSnapshotCollector.Default,
    private val externalStorageRootProvider: () -> String = {
        Environment.getExternalStorageDirectory().absolutePath
    },
) {

    open fun collectSnapshot(): MountNativeSnapshot = collector.collect(
        readPayload = {
            nativeCollectSnapshot(runCatching(externalStorageRootProvider).getOrDefault(""))
        },
        parse = ::parse,
        unavailable = { status -> MountNativeSnapshot(collection = status) },
    )

    internal fun parse(raw: String): MountNativeSnapshot {
        if (raw.isBlank()) {
            return MountNativeSnapshot()
        }

        NativePayloadContract.requireKeys(raw, "AVAILABLE")

        var snapshot = MountNativeSnapshot()
        val findings = mutableListOf<MountNativeFinding>()

        raw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .forEach { line ->
                when {
                    line.startsWith("FINDING=") -> {
                        val parts = line.removePrefix("FINDING=").split('\t')
                        if (parts.size >= 5) {
                            findings += MountNativeFinding(
                                group = parts[0],
                                severity = parts[1],
                                label = parts[2],
                                value = parts[3],
                                detail = parts[4],
                                kind = parts.getOrNull(5)?.takeIf { it.isNotBlank() },
                                copyDetail = parseCopyParts(parts, 6),
                            )
                        }
                    }

                    line.contains('=') -> {
                        val key = line.substringBefore('=')
                        val value = line.substringAfter('=')
                        snapshot = snapshot.applyEntry(key, value)
                    }
                }
            }

        if (snapshot.anonymousDeviceState != MountAnonymousDeviceState.NOT_COLLECTED &&
            snapshot.anonymousDeviceDetail.isBlank()
        ) {
            snapshot = snapshot.copy(
                anonymousDeviceState = MountAnonymousDeviceState.UNAVAILABLE,
                anonymousDeviceDetail = "The native anonymous-device result omitted its diagnostic detail.",
                anonymousDeviceDetailCopy = null,
                anonymousDeviceDetailOmitted = true,
            )
        }
        return snapshot.copy(findings = findings)
    }

    private fun MountNativeSnapshot.applyEntry(
        key: String,
        value: String,
    ): MountNativeSnapshot {
        return when (key) {
            "ANON_DEVICE_STATE" -> copy(
                anonymousDeviceState = when (value) {
                    "UNAVAILABLE" -> MountAnonymousDeviceState.UNAVAILABLE
                    "UNSUPPORTED" -> MountAnonymousDeviceState.UNSUPPORTED
                    "INCONCLUSIVE" -> MountAnonymousDeviceState.INCONCLUSIVE
                    "PARTIAL" -> MountAnonymousDeviceState.PARTIAL
                    "OBSERVED" -> MountAnonymousDeviceState.OBSERVED
                    "NO_GAPS" -> MountAnonymousDeviceState.NO_GAPS
                    else -> MountAnonymousDeviceState.NOT_COLLECTED
                },
            )
            "ANON_DEVICE_DETAIL" -> copy(anonymousDeviceDetail = value)
            "ANON_DEVICE_PARTS" -> copy(
                anonymousDeviceDetailCopy = parseCopyParts(value.split('\t'), 0),
            )
            "AVAILABLE" -> copy(available = value.asBool())
            "MOUNTS_READABLE" -> copy(mountsReadable = value.asBool())
            "MOUNTINFO_READABLE" -> copy(mountInfoReadable = value.asBool())
            "MAPS_READABLE" -> copy(mapsReadable = value.asBool())
            "FILESYSTEMS_READABLE" -> copy(filesystemsReadable = value.asBool())
            "INIT_NAMESPACE_READABLE" -> copy(initNamespaceReadable = value.asBool())
            "STATX_SUPPORTED" -> copy(statxSupported = value.asBool())
            "PERMISSION_TOTAL" -> copy(permissionTotal = value.toIntOrNull() ?: permissionTotal)
            "PERMISSION_DENIED" -> copy(permissionDenied = value.toIntOrNull() ?: permissionDenied)
            "PERMISSION_ACCESSIBLE" -> copy(
                permissionAccessible = value.toIntOrNull() ?: permissionAccessible
            )

            "MOUNT_ENTRY_COUNT" -> copy(mountEntryCount = value.toIntOrNull() ?: mountEntryCount)
            "MOUNTINFO_ENTRY_COUNT" -> copy(
                mountInfoEntryCount = value.toIntOrNull() ?: mountInfoEntryCount
            )

            "MAP_LINE_COUNT" -> copy(mapLineCount = value.toIntOrNull() ?: mapLineCount)
            "BUSYBOX" -> copy(busyboxDetected = value.asBool())
            "ROOT_MOUNT_ARTIFACT" -> copy(rootMountArtifactDetected = value.asBool())
            "MAGISK_MOUNT" -> copy(magiskMountDetected = value.asBool())
            "ZYGISK_CACHE" -> copy(zygiskCacheDetected = value.asBool())
            "SYSTEM_RW" -> copy(systemRwDetected = value.asBool())
            "OVERLAY_MOUNT" -> copy(overlayMountDetected = value.asBool())
            "NAMESPACE_ANOMALY" -> copy(namespaceAnomalyDetected = value.asBool())
            "DATA_ADB" -> copy(dataAdbDetected = value.asBool())
            "DEBUG_RAMDISK" -> copy(debugRamdiskDetected = value.asBool())
            "HYBRID_MOUNT" -> copy(hybridMountDetected = value.asBool())
            "META_HYBRID_MOUNT" -> copy(metaHybridMountDetected = value.asBool())
            "SUSPICIOUS_TMPFS" -> copy(suspiciousTmpfsDetected = value.asBool())
            "KSU_OVERLAY" -> copy(ksuOverlayDetected = value.asBool())
            "LOOP_DEVICE" -> copy(loopDeviceDetected = value.asBool())
            "DM_VERITY_BYPASS" -> copy(dmVerityBypassDetected = value.asBool())
            "MOUNT_PROPAGATION" -> copy(mountPropagationAnomaly = value.asBool())
            "INCONSISTENT_MOUNT" -> copy(inconsistentMountDetected = value.asBool())
            "MOUNT_ID_LOOPHOLE" -> copy(mountIdLoopholeDetected = value.asBool())
            "FUTILE_HIDE" -> copy(futileHideDetected = value.asBool())
            "STATX_MNT_ID_MISMATCH" -> copy(statxMntIdMismatch = value.asBool())
            "BIND_MOUNT_DETECTED" -> copy(bindMountDetected = value.asBool())
            "MOUNT_OPTIONS_ANOMALY" -> copy(mountOptionsAnomaly = value.asBool())
            "STATX_MOUNT_ROOT_ANOMALY" -> copy(statxMountRootAnomaly = value.asBool())
            "STATX_MOUNT_ROOT_ATTRIBUTE" -> copy(statxMountRootAttribute = value.asBool())
            "OVERLAYFS_KERNEL_SUPPORT" -> copy(overlayfsKernelSupport = value.asBool())
            "SYSTEM_FS_TYPE_ANOMALY" -> copy(systemFsTypeAnomaly = value.asBool())
            "TMPFS_SIZE_ANOMALY" -> copy(tmpfsSizeAnomaly = value.asBool())
            else -> this
        }
    }

    private fun String.asBool(): Boolean = NativePayloadCodec.decodeFlag(this)

    private fun parseCopyParts(parts: List<String>, start: Int): MountCopyPart? {
        val count = parts.getOrNull(start)?.toIntOrNull() ?: return null
        if (count <= 0) return null
        var index = start + 1
        val parsed = mutableListOf<MountCopyPart>()
        repeat(count) {
            val code = parts.getOrNull(index++) ?: return null
            val argc = parts.getOrNull(index++)?.toIntOrNull() ?: return null
            if (argc < 0 || index + argc > parts.size) return null
            val args = parts.subList(index, index + argc).toList()
            index += argc
            val part = if (code == "RAW") {
                if (argc != 1) return null
                MountCopyPart.Raw(args[0])
            } else {
                MountCopyPart.Fixed(MountCopyPartKind.fromCode(code) ?: return null, args)
            }
            parsed += part
        }
        return parsed.singleOrNull() ?: MountCopyPart.Join(MountCopyJoin.SENTENCE, parsed)
    }

    private external fun nativeCollectSnapshot(externalStorageRoot: String): String
}
