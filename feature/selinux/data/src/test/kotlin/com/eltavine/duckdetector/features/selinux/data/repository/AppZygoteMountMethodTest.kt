package com.eltavine.duckdetector.features.selinux.data.repository

import com.eltavine.duckdetector.capability.selinuxpolicy.data.AppZygoteMountPath
import com.eltavine.duckdetector.capability.selinuxpolicy.data.AppZygoteMountSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppZygoteMountMethodTest {
    @Test fun `verified carrier with only generic cross namespace differences is not a positive`() {
        val snapshot = AppZygoteMountSnapshot(
            attempted = true, available = true, carrierVerified = true, mountInfoAvailable = true,
            paths = listOf(AppZygoteMountPath(
                "/mnt", true, true, label = "u:object_r:tmpfs:s0",
                directoryFirstEntry = null, mountId = 15, mountFs = "tmpfs",
            )),
        )
        val result = buildAppZygoteMountMethod(
            snapshot,
            "16 1 0:12 / /mnt rw - tmpfs tmpfs rw\n", manufacturer = "test", apiLevel = 30,
            mainOriginalMarkers = emptyList(),
        )
        assertEquals("Unavailable", result.status)
        assertNull(result.isSecure)
        assertTrue(result.details.orEmpty().contains("equal=false"))
    }

    @Test fun `denial, missing preload and carrier crash never mean clean`() {
        val denied = buildAppZygoteMountMethod(
            AppZygoteMountSnapshot(
                attempted = true, available = false, carrierVerified = false,
                attrErrno = 13, failureReason = "SELinux preload crashed",
            ),
            "",
        )
        assertEquals("Unavailable", denied.status)
        assertNull(denied.isSecure)
        assertTrue(denied.details.orEmpty().contains("SELinux preload crashed"))
        val notStarted = buildAppZygoteMountMethod(AppZygoteMountSnapshot(), null)
        assertEquals("Unavailable", notStarted.status)
        assertFalse(notStarted.details.orEmpty().contains("equal=true"))
    }

    @Test fun `native negative ctime respects original manufacturer exception`() {
        val snapshot = AppZygoteMountSnapshot(
            attempted = true, available = true, carrierVerified = true,
            attrNativeClockExact = true, attrCtimeDeltaNs = -1,
            paths = completeDirectories(),
        )
        assertEquals(false, buildAppZygoteMountMethod(snapshot, null, "other", 29).isSecure)
        for (manufacturer in listOf("vivo", "VIVO")) {
            assertEquals(true, buildAppZygoteMountMethod(snapshot, null, manufacturer, 29).isSecure)
        }
    }

    @Test fun `directory positive is independent of unavailable ctime and mount collection`() {
        val snapshot = AppZygoteMountSnapshot(
            attempted = true, available = true, carrierVerified = true,
            paths = listOf(AppZygoteMountPath("/mnt", true, true, directoryAttempted = true,
                directoryResultAvailable = true, directoryFirstEntry = true)),
        )
        assertEquals(false, buildAppZygoteMountMethod(snapshot, null, "vivo", 30).isSecure)
        assertNull(buildAppZygoteMountMethod(snapshot.copy(carrierVerified = false), null, "vivo", 30).isSecure)
    }

    @Test fun `mount bits require same original predicate on both carriers unless carrier failed`() {
        val snapshot = AppZygoteMountSnapshot(
            attempted = true, available = true, carrierVerified = true,
            attrNativeClockExact = true, attrCtimeDeltaNs = 1,
            paths = completeDirectories(),
            mountGapMarkers = listOf("NativeTest original: NativeTest mount bits=4"),
        )
        assertEquals(false, buildAppZygoteMountMethod(snapshot, null, "test", 30,
            mainOriginalMarkers = listOf("NativeTest mount bits=4")).isSecure)
        assertEquals(true, buildAppZygoteMountMethod(snapshot, null, "test", 30,
            mainOriginalMarkers = listOf("NativeTest mount bits=16")).isSecure)
        assertNull(buildAppZygoteMountMethod(snapshot, null, "test", 30,
            mainOriginalMarkers = null).isSecure)
        assertEquals(false, buildAppZygoteMountMethod(AppZygoteMountSnapshot(), null, "test", 30,
            carrierFailed = true, mainOriginalMarkers = listOf("NativeTest mount bits=8")).isSecure)
        assertNull(buildAppZygoteMountMethod(AppZygoteMountSnapshot(), null, "test", 30,
            mainOriginalMarkers = listOf("NativeTest mount bits=8")).isSecure)
    }

    private fun completeDirectories() = listOf("/mnt", "/mnt/obb", "/mnt/asec").map {
        AppZygoteMountPath(it, true, true, directoryAttempted = true, directoryResultAvailable = true)
    }

    @Test fun `directory JNI failure is not a complete negative`() {
        val paths = completeDirectories()
        val snapshot = AppZygoteMountSnapshot(attempted = true, available = true,
            carrierVerified = true, attrNativeClockExact = true, attrCtimeDeltaNs = 1, paths = paths)
        fun check(value: AppZygoteMountSnapshot) = buildAppZygoteMountMethod(value, null, "test", 29)
        assertEquals(true, check(snapshot).isSecure)
        assertNull(check(snapshot.copy(paths = paths.map {
            if (it.path == "/mnt/obb") it.copy(directoryResultAvailable = false) else it
        })).isSecure)
        // The native path loop stops on opendir failure; later intentional skips
        // carry directoryResultAvailable=true, directoryAttempted=false.
        assertEquals(true, check(snapshot.copy(paths = listOf(
            paths[0].copy(directoryErrno = 13),
            paths[1].copy(directoryAttempted = false),
            paths[2].copy(directoryAttempted = false),
        ))).isSecure)
        assertNull(check(snapshot.copy(paths = emptyList())).isSecure)
        assertEquals(false, check(snapshot.copy(attrCtimeDeltaNs = -1, paths = emptyList())).isSecure)
    }

}
