/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */
package com.eltavine.duckdetector.features.selinux.data.repository

import android.os.Build
import com.eltavine.duckdetector.capability.earlypreload.data.EarlyMountPreloadStore
import com.eltavine.duckdetector.capability.selinuxpolicy.data.AppZygoteMountInfo
import com.eltavine.duckdetector.capability.selinuxpolicy.data.AppZygoteMountSnapshot
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
import com.eltavine.duckdetector.features.selinux.domain.SelinuxOracle
import java.io.File

private const val MAX_MOUNTINFO_BYTES = 8 * 1024 * 1024

internal fun buildAppZygoteMountMethod(
    snapshot: AppZygoteMountSnapshot,
    mainMountinfo: String? = runCatching {
        File("/proc/self/mountinfo").bufferedReader().use { reader ->
            val buffer = CharArray(8192)
            val contents = StringBuilder()
            while (true) {
                val count = reader.read(buffer)
                if (count == -1) break
                if (contents.length + count > MAX_MOUNTINFO_BYTES) return@use null
                contents.append(buffer, 0, count)
            }
            contents.toString()
        }
    }.getOrNull(),
    manufacturer: String = Build.MANUFACTURER.orEmpty(),
    apiLevel: Int = Build.VERSION.SDK_INT,
    carrierFailed: Boolean = false,
    mainOriginalMarkers: List<String>? = mainMountinfo?.let { contents ->
        runCatching {
            val preload = EarlyMountPreloadStore.currentResult()
            val historical = preload.mntStringsTarget.takeIf {
                preload.mntStringsStatus in setOf(
                    "present_in_current_mounts", "hidden_suspicious_record", "suspicious_record",
                    "historical_partition_absent", "historical_other_record", "unavailable_mountinfo",
                )
            }.orEmpty()
            AppZygoteMountInfo.readOriginalMountMarkers(contents, historical)
        }.getOrNull()
    },
): SelinuxCheckResult {
    val verified = snapshot.attempted && snapshot.carrierVerified
    val attrPositive = verified && snapshot.attrNativeClockExact &&
        snapshot.attrCtimeDeltaNs?.let { it < 0L } == true &&
        manufacturer != "vivo" && manufacturer != "VIVO"
    val directoryPositive = verified && snapshot.paths.any {
        it.path in setOf("/mnt", "/mnt/obb", "/mnt/asec") &&
            it.directoryAttempted && it.directoryResultAvailable && it.directoryFirstEntry == true
    }
    val carrierBits = AppZygoteMountInfo.originalMountBits(snapshot.mountGapMarkers).takeIf { verified }
    val mainBits = AppZygoteMountInfo.originalMountBits(mainOriginalMarkers)
    // NativeTest FindMountInfoLoophole (API >= 30): correlate bit4/8/16.
    // Only a failed carrier (original bit32 / Error 999) uses main bits alone.
    val mountBits = if (apiLevel >= 30 && mainBits != null) {
        when {
            carrierFailed -> mainBits
            carrierBits != null -> mainBits and carrierBits
            else -> 0
        }
    } else 0
    val positive = attrPositive || directoryPositive || mountBits != 0
    val mountLimited = apiLevel >= 30 && (
        mainBits == null || (!carrierFailed && carrierBits == null) ||
            mainOriginalMarkers.orEmpty().any { it.startsWith("NativeTest bit8 historical TLS unavailable") } ||
            (!carrierFailed && snapshot.mountGapMarkers.any { it.startsWith("NativeTest original: NativeTest bit8 historical TLS unavailable") })
        )
    val directoryLimited = listOf("/mnt", "/mnt/obb", "/mnt/asec").any { target ->
        snapshot.paths.none { it.path == target && it.directoryResultAvailable }
    }
    val unavailable = !verified || !snapshot.available || !snapshot.attrNativeClockExact || mountLimited || directoryLimited
    val current = mainMountinfo?.let(AppZygoteMountInfo::parse).orEmpty()
    val comparisons = if (snapshot.mountInfoAvailable && mainMountinfo != null) {
        AppZygoteMountInfo.compare(snapshot, current)
    } else emptyList()
    val details = buildList {
        add("App zygote preload captured=${snapshot.attempted}")
        add("Carrier verified=${snapshot.carrierVerified}")
        add("Available=${snapshot.available}")
        add("attr/current ctime delta ns=${snapshot.attrCtimeDeltaNs ?: "unavailable"}; errno=${snapshot.attrErrno ?: "-"}; native coarse clock=${snapshot.attrNativeClockExact}")
        val attrDelta = snapshot.attrCtimeDeltaNs
        if (snapshot.attrNativeClockExact && attrDelta != null) {
            add("NativeTest original attr/current bit1 negative-delta condition=" +
                (attrDelta < 0L) +
                "; NativeTest excludes vivo/VIVO; normal clocks and inode ages can also produce negative deltas.")
        }
        add("App zygote mountinfo available=${snapshot.mountInfoAvailable}; errno=${snapshot.mountInfoErrno ?: "-"}")
        snapshot.paths.forEach { path ->
            add(
                "${path.path}: label=${path.label ?: "unavailable"}; " +
                    "errno=${path.errno ?: "-"}; " +
                    "directory attempted=${path.directoryAttempted}; " +
                    "directory result available=${path.directoryResultAvailable}; " +
                    "first readdir entry=${path.directoryFirstEntry ?: "unavailable"}; " +
                    "dir errno=${path.directoryErrno ?: "-"}; " +
                    "app_zygote mount id=${path.mountId ?: "-"}; " +
                    "fs=${path.mountFs ?: "-"}; source=${path.mountSource ?: "-"}",
            )
        }
        comparisons.forEach {
            add("Cross-process mount ID ${it.path}: app_zygote=${it.appZygoteId ?: "-"}, " +
                "app=${it.mainId ?: "-"}, equal=${it.matches ?: "unknown"}")
        }
        add("App zygote mount ID gaps=${snapshot.mountGapMarkers.ifEmpty { listOf("none observed or unavailable") }}")
        add("Main process mount ID gaps=${mainMountinfo?.let(AppZygoteMountInfo::gapMarkers) ?: listOf("unavailable")}")
        add("NativeTest original positives: attr/current=$attrPositive, directory=$directoryPositive, correlated mount bits=$mountBits")
        if (carrierFailed) add("NativeTest Error 999: App Zygote carrier failed; main mount ID fallback applies.")
        if (mountLimited) add("Original mount ID predicate coverage incomplete.")
        if (directoryLimited) add("Original directory predicate coverage incomplete.")
        add("Cross-namespace mount IDs may legitimately differ; original bit predicates are anomalies, not proof of root.")
        snapshot.failureReason?.let(::add)
    }.joinToString("\n")
    return SelinuxCheckResult(
        method = SelinuxOracle.APP_ZYGOTE_MOUNT.label,
        status = when {
            positive -> "Detected"
            unavailable -> "Unavailable"
            else -> "No anomaly observed"
        },
        isSecure = when {
            positive -> false
            unavailable -> null
            else -> true
        },
        permissionDenied = false,
        oracle = SelinuxOracle.APP_ZYGOTE_MOUNT,
        details = details,
    )
}
