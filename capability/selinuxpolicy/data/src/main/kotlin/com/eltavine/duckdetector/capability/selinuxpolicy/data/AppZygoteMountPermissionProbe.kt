/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */
package com.eltavine.duckdetector.capability.selinuxpolicy.data

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import com.eltavine.duckdetector.core.native.DuckDetectorNativeLibrary
import java.io.ByteArrayOutputStream

/** A bounded, fail-local observation taken by the app_zygote *before* it forks isolated children. */
private const val MAX_MOUNTINFO_BYTES = 8 * 1024 * 1024

internal class AppZygoteMountPermissionProbe {
    private external fun nativeFirstDirectoryEntry(path: String): Int
    private external fun nativeAttrCtimeDelta(): LongArray
    private external fun nativeOriginalMountIdMarkers(mountinfo: String, historicalTarget: String?): Array<String>?
    internal fun readOriginalMountMarkers(mountinfo: String, historicalTarget: String?): List<String>? =
        if (DuckDetectorNativeLibrary.isLoaded) {
            runCatching { nativeOriginalMountIdMarkers(mountinfo, historicalTarget)?.toList() }.getOrNull()
        } else null

    fun inspect(): AppZygoteMountSnapshot {
        val nativeAttr = if (DuckDetectorNativeLibrary.isLoaded) {
            runCatching { nativeAttrCtimeDelta() }.getOrNull()
        } else null
        val nativeClockExact = nativeAttr?.size == 3 && nativeAttr.getOrNull(0) == 1L
        // Preserve the original Java observation only as an explicitly
        // non-equivalent fallback when the native coarse-clock path fails.
        val fallbackAttr = if (!nativeClockExact) {
            runCatching { Os.lstat("/proc/self/attr/current").st_ctim }
        } else null
        val elapsed = if (nativeClockExact) {
            nativeAttr[1]
        } else {
            val nowNs = System.currentTimeMillis() * 1_000_000L
            fallbackAttr?.getOrNull()?.let {
                it.tv_sec * 1_000_000_000L + it.tv_nsec - nowNs
            }
        }
        val attrError = if (nativeClockExact) null else {
            (fallbackAttr?.exceptionOrNull() as? ErrnoException)?.errno
                ?: nativeAttr?.getOrNull(2)?.toInt()?.takeIf { it != 0 }
        }
        val table = runCatching {
            val fd = Os.open(
                "/proc/self/mountinfo",
                OsConstants.O_RDONLY or OsConstants.O_CLOEXEC,
                0,
            )
            try {
                val output = ByteArrayOutputStream()
                val chunk = ByteArray(8192)
                var complete = false
                while (output.size() < MAX_MOUNTINFO_BYTES) {
                    val count = Os.read(fd, chunk, 0, minOf(chunk.size, MAX_MOUNTINFO_BYTES - output.size()))
                    if (count <= 0) {
                        complete = count == 0
                        break
                    }
                    output.write(chunk, 0, count)
                }
                if (!complete) {
                    // A full buffer might coincide with EOF: a single read disambiguates
                    // without accepting a partial mount table as authoritative.
                    complete = Os.read(fd, chunk, 0, 1) == 0
                }
                output.toString("UTF-8") to complete
            } finally {
                Os.close(fd)
            }
        }
        val mountText = table.getOrNull()?.first
        val mountComplete = table.getOrNull()?.second == true
        val mounts = mountText?.let(AppZygoteMountInfo::parse).orEmpty()
        // Original bit4/bit16 predicates come from the same shared C++
        // implementation used at startup and runtime. The existing Kotlin
        // heuristic remains independent and is labelled separately.
        val originalMountMarkers = if (mountComplete && mountText != null) {
            readOriginalMountMarkers(mountText, null)
        } else null
        var directoryScanStopped = false
        val paths = listOf("/mnt", "/mnt/obb", "/mnt/asec", "/data", "/apex/com.android.art")
            .map { path ->
                val mount = mounts[path]
                if (path !in listOf("/mnt", "/mnt/obb", "/mnt/asec")) {
                    return@map AppZygoteMountPath(
                        path = path, attempted = true, available = mount != null,
                        mountId = mount?.id, mountFs = mount?.fs, mountSource = mount?.source,
                    )
                }
                val context = runCatching {
                    Os.getxattr(path, "security.selinux")
                        .toString(Charsets.UTF_8).trimEnd('\u0000')
                }
                val label = context.getOrNull()
                // NativeTest gates on lgetxattr and stat before opendir.
                // Keep the native gate authoritative; the Java label is diagnostic.
                val skippedAfterOpenFailure = directoryScanStopped
                val directoryAttempted = !skippedAfterOpenFailure && DuckDetectorNativeLibrary.isLoaded
                val dirCode = if (directoryAttempted) {
                    runCatching { nativeFirstDirectoryEntry(path) }.getOrNull()
                } else null
                // NativeTest breaks this path loop specifically when opendir fails.
                if (dirCode != null && dirCode <= -4096) directoryScanStopped = true
                AppZygoteMountPath(
                    path = path,
                    attempted = true,
                    available = label != null || mount != null,
                    errno = (context.exceptionOrNull() as? ErrnoException)?.errno,
                    label = label,
                    directoryAttempted = directoryAttempted,
                    // An original opendir failure stops the remaining path loop.
                    // The intentional skip is complete, unlike a failed JNI invocation.
                    directoryResultAvailable = skippedAfterOpenFailure || dirCode != null,
                    directoryFirstEntry = dirCode?.takeIf { it >= 0 }?.let { it > 0 },
                    directoryErrno = dirCode?.takeIf { it < 0 }?.let { if (it <= -4096) -it - 4096 else -it },
                    mountId = mount?.id, mountFs = mount?.fs, mountSource = mount?.source,
                )
            }
        return AppZygoteMountSnapshot(
            attempted = true,
            available = nativeClockExact || fallbackAttr?.isSuccess == true ||
                mounts.isNotEmpty() || paths.any { it.available },
            attrAttempted = true,
            attrCtimeDeltaNs = elapsed,
            attrErrno = attrError,
            attrNativeClockExact = nativeClockExact,
            mountInfoAvailable = mountComplete && mounts.isNotEmpty(),
            mountInfoErrno = (table.exceptionOrNull() as? ErrnoException)?.errno,
            paths = paths,
            mountGapMarkers = buildList {
                when {
                    originalMountMarkers == null ->
                        add("NativeTest original bit4/bit16 unavailable: complete mountinfo and native parser required")
                    originalMountMarkers.isEmpty() ->
                        add("NativeTest original bit4/bit16 predicates not observed")
                    else -> originalMountMarkers.forEach { add("NativeTest original: $it") }
                }
                mountText?.takeIf { mountComplete }?.let(AppZygoteMountInfo::gapMarkers)
                    ?.forEach { add("Existing heuristic: $it") }
            },
            failureReason = when {
                table.isSuccess && !mountComplete -> "App Zygote mountinfo truncated; mount IDs are unverified"
                !nativeClockExact && fallbackAttr?.isFailure == true &&
                    table.isFailure && paths.none { it.available } ->
                    "App Zygote procfs, mountinfo and xattrs unavailable"
                else -> null
            },
        )
    }
}
