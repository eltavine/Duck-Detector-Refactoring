// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.zygisk.data.startup

import android.os.BadParcelableException
import android.os.Bundle
import android.system.OsConstants
import com.eltavine.duckdetector.capability.helperprocess.data.startup.StartupProcfsSnapshot
import com.eltavine.duckdetector.capability.helperprocess.data.startup.StartupProcfsSnapshot.Failure
import com.eltavine.duckdetector.features.zygisk.domain.ProcfsTimingSample
import com.eltavine.duckdetector.features.zygisk.domain.ProcfsTimingState

private const val SNAPSHOT = "procfs_metadata"
private const val PID = "factory_pid"
private const val REFERENCE_NS = "reference_ctime_ns"
private const val MAPS_NS = "maps_ctime_ns"
private const val REFERENCE_INODE = "reference_inode"
private const val MAPS_INODE = "maps_inode"
private const val FAILURE = "failure"
private const val AT_REFERENCE = "at_reference"
private const val ERRNO = "errno"

internal fun Bundle.putProcfsSnapshot(snapshot: StartupProcfsSnapshot?) {
    if (snapshot == null) return
    val data = Bundle()
    data.putInt(PID, snapshot.pid)
    if (snapshot.failure != null) {
        data.putString(FAILURE, snapshot.failure.name)
        data.putBoolean(AT_REFERENCE, snapshot.reference == null)
        data.putInt(ERRNO, snapshot.errno)
    } else {
        data.putLong(REFERENCE_NS, snapshot.reference.ctimeNs)
        data.putLong(MAPS_NS, snapshot.maps.ctimeNs)
        data.putLong(REFERENCE_INODE, snapshot.reference.inode)
        data.putLong(MAPS_INODE, snapshot.maps.inode)
    }
    putBundle(SNAPSHOT, data)
}

// Decode optional metadata separately so an unreadable nested parcel cannot drop valid I/O.
internal fun Bundle.procfsSample(): ProcfsTimingSample = try {
    decodeProcfsSample()
} catch (_: BadParcelableException) {
    ProcfsTimingSample.Unavailable()
} catch (_: ClassCastException) {
    ProcfsTimingSample.Unavailable()
}

private fun Bundle.decodeProcfsSample(): ProcfsTimingSample {
    val missing = ProcfsTimingSample.Unavailable()
    val data = getBundle(SNAPSHOT) ?: return missing
    val pid = getInt(BaseZygiskStartupReadService.KEY_PID, -1)
    if (pid <= 1 || data.getInt(PID, -1) != pid) return missing
    if (data.containsKey(FAILURE)) {
        if (!data.containsKey(AT_REFERENCE) || data.containsKey(REFERENCE_NS) || data.containsKey(MAPS_NS) ||
            data.containsKey(REFERENCE_INODE) || data.containsKey(MAPS_INODE)
        ) return missing
        val reference = data.getBoolean(AT_REFERENCE)
        val errno = data.getInt(ERRNO, -1)
        if (errno < 0) return missing
        return when (data.getString(FAILURE)) {
            Failure.REFERENCE_MISSING.name ->
                if (reference && errno == OsConstants.ENOENT) ProcfsTimingSample.ReferenceMissing(errno) else missing
            Failure.PERMISSION_LIMITED.name -> when (errno) {
                0, OsConstants.EACCES, OsConstants.EPERM -> ProcfsTimingSample.Denied(reference, errno)
                else -> missing
            }
            Failure.UNAVAILABLE.name -> ProcfsTimingSample.Unavailable(reference, errno)
            else -> missing
        }
    }
    if (data.containsKey(AT_REFERENCE) || data.containsKey(ERRNO)) return missing
    return validatedProcfsPair(
        referenceNs = data.getLong(REFERENCE_NS, -1),
        mapsNs = data.getLong(MAPS_NS, -1),
        referenceInode = data.getLong(REFERENCE_INODE, -1),
        mapsInode = data.getLong(MAPS_INODE, -1),
    )
}

internal fun validatedProcfsPair(
    referenceNs: Long,
    mapsNs: Long,
    referenceInode: Long,
    mapsInode: Long,
): ProcfsTimingSample {
    val pair = ProcfsTimingSample.Pair(referenceNs, mapsNs, referenceInode, mapsInode)
    return if (pair.state == ProcfsTimingState.UNAVAILABLE) ProcfsTimingSample.Unavailable() else pair
}
