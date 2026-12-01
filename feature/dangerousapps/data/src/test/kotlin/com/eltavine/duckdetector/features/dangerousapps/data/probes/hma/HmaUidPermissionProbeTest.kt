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

package com.eltavine.duckdetector.features.dangerousapps.data.probes.hma

import com.eltavine.duckdetector.features.dangerousapps.domain.*
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test
import java.lang.reflect.InvocationTargetException
import kotlin.coroutines.cancellation.CancellationException

class HmaUidPermissionProbeTest {
    private val caller = HmaUidPermissionCaller(10042, "caller", 37, 3_700_000, true, true)
    private val permission = HmaUidPermissionPolicy.PERMISSIONS.first()
    private val installed = HmaUidPermissionPackage(10043, "installed.target", true, "/data/app/target/base.apk")

    private open inner class Calls : HmaUidPermissionPackageCalls {
        val trace = mutableListOf<String>()
        override fun packages(uid: Int): List<String> {
            trace += "packages:$uid"
            return if (uid == caller.uid) listOf(caller.packageName) else emptyList()
        }
        override fun permission(uid: Int, permission: String): Boolean {
            trace += "permission:$uid:$permission"
            return uid == caller.uid && permission == "android.permission.INTERNET" ||
                uid == 10043 && permission == this@HmaUidPermissionProbeTest.permission
        }
        override fun application(packageName: String, userId: Int): HmaUidPermissionPackage? {
            trace += "application:$packageName:$userId"
            return installed.takeIf { it.packageName == packageName && it.uid / 100000 == userId }
        }
    }

    private fun probe(calls: HmaUidPermissionPackageCalls, identity: HmaUidPermissionCaller = caller,
        now: () -> Long = { 0L }, budget: Long = 1, limit: Int = 16,
        installations: () -> List<HmaUidPermissionPackage> = { listOf(installed) }) =
        HmaUidPermissionProbe(calls, { identity }, installations, now, budget, limit)

    @Test fun `a numeric UID system-config grant without an installed package is not a visibility anomaly`() = runTest {
        // PermissionService falls back to SystemConfig grants when getPackage(uid) is null.
        val result = probe(Calls(), installations = { emptyList() }).run(DangerousPackageVisibility.FULL)
        assertTrue("A permission grant alone is not an installed package: ${result.uids}", result.uids.isEmpty())
        assertEquals(HmaCheckState.INCONCLUSIVE, result.state)
        assertTrue(result.detail.contains("current-user installation=1"))
    }

    @Test fun `supported versions before Android 17 QPR2 compare UIDs with fresh caller controls`() = runTest {
        for ((sdk, sdkFull) in listOf(35 to 0, 36 to 3_600_000, 36 to 3_600_001,
            37 to 3_700_000, 37 to 3_700_001)) {
            val calls = Calls()
            val result = probe(calls, caller.copy(sdk = sdk, sdkFull = sdkFull)).run(DangerousPackageVisibility.FULL)
            assertEquals("API $sdk / full $sdkFull", HmaCheckState.EXPERIMENTAL_ANOMALY, result.state)
            assertEquals(listOf(10043), result.uids)
            assertEquals(2, calls.trace.count { it == "packages:10043" })
            assertEquals(2, calls.trace.count { it == "permission:10043:$permission" })
            assertEquals(2, calls.trace.count { it == "packages:10042" })
            assertEquals(2, calls.trace.count { it == "application:installed.target:0" })
        }
    }

    @Test fun `another user with the same appId and uninstalled records do not establish an installation`() = runTest {
        for (record in listOf(installed.copy(uid = 110043), installed.copy(installed = false))) {
            val calls = Calls()
            val result = probe(calls, installations = { listOf(record) }).run(DangerousPackageVisibility.FULL)
            assertEquals(HmaCheckState.INCONCLUSIVE, result.state)
            assertTrue(result.uids.isEmpty())
            assertFalse(calls.trace.any { it.startsWith("application:") })
        }
    }

    @Test fun `both fresh point queries must retain the installed fullUID package and source identity`() = runTest {
        val changed = listOf(null, installed.copy(uid = 10044), installed.copy(installed = false),
            installed.copy(packageName = "replaced.target"), installed.copy(sourceDir = "/data/app/replacement/base.apk"))
        for (changedRead in 1..2) for (replacement in changed) {
            val calls = object : Calls() {
                var reads = 0
                override fun application(packageName: String, userId: Int): HmaUidPermissionPackage? =
                    if (++reads == changedRead) replacement else super.application(packageName, userId)
            }
            val result = probe(calls).run(DangerousPackageVisibility.FULL)
            assertEquals("Changed read $changedRead: $replacement", HmaCheckState.INCONCLUSIVE, result.state)
            assertTrue(result.uids.isEmpty())
        }
    }

    @Test fun `granting an empty permission to a foreign UID invalidates its candidate`() = runTest {
        val calls = object : Calls() {
            override fun permission(uid: Int, permission: String): Boolean =
                uid == installed.uid && permission.isEmpty() || super.permission(uid, permission)
        }
        val result = probe(calls).run(DangerousPackageVisibility.FULL)
        assertEquals(HmaCheckState.INCONCLUSIVE, result.state)
        assertTrue(result.uids.isEmpty())
    }

    @Test fun `secondary user installation point queries retain the full UID and current user`() = runTest {
        val secondaryCaller = caller.copy(uid = 1010042)
        val secondaryPackage = installed.copy(uid = 1010043)
        val calls = object : Calls() {
            override fun packages(uid: Int) = if (uid == secondaryCaller.uid) listOf(caller.packageName) else emptyList()
            override fun permission(uid: Int, permission: String): Boolean =
                uid == secondaryCaller.uid && permission == "android.permission.INTERNET" ||
                    uid == secondaryPackage.uid && permission == this@HmaUidPermissionProbeTest.permission
            override fun application(packageName: String, userId: Int): HmaUidPermissionPackage {
                assertEquals(secondaryPackage.packageName, packageName)
                assertEquals(10, userId)
                return secondaryPackage
            }
        }
        val result = probe(calls, secondaryCaller, installations = { listOf(secondaryPackage) })
            .run(DangerousPackageVisibility.FULL)
        assertEquals(HmaCheckState.EXPERIMENTAL_ANOMALY, result.state)
        assertEquals(listOf(1010043), result.uids)
    }

    @Test fun `installation inventory and point query failures remain failures`() = runTest {
        for ((cause, state) in listOf(SecurityException() to HmaCheckState.PERMISSION_LIMITED,
            NoSuchMethodException() to HmaCheckState.UNAVAILABLE)) {
            val inventoryResult = probe(Calls(), installations = { throw InvocationTargetException(cause) })
                .run(DangerousPackageVisibility.FULL)
            assertEquals(state, inventoryResult.state)
            assertTrue(inventoryResult.uids.isEmpty())
            val calls = object : Calls() {
                override fun application(packageName: String, userId: Int): HmaUidPermissionPackage? =
                    throw InvocationTargetException(cause)
            }
            val pointResult = probe(calls).run(DangerousPackageVisibility.FULL)
            assertEquals(state, pointResult.state)
            assertTrue(pointResult.uids.isEmpty())
        }
    }

    @Test fun `grant-only UIDs do not consume installed candidate verification slots`() = runTest {
        val calls = object : Calls() {
            override fun permission(uid: Int, permission: String): Boolean =
                uid in 10000..10030 && permission == this@HmaUidPermissionProbeTest.permission ||
                    super.permission(uid, permission)
        }
        val result = probe(calls).run(DangerousPackageVisibility.FULL)
        assertEquals(HmaCheckState.EXPERIMENTAL_ANOMALY, result.state)
        assertEquals(listOf(installed.uid), result.uids)
        assertTrue(result.detail.contains("current-user installation=31"))
        assertTrue(result.detail.contains("candidate limit reached=false"))
    }

    @Test fun `cancellation between synchronous package calls stops the UID scan`() = runTest {
        lateinit var scan: Job
        val calls = object : Calls() {
            override fun permission(uid: Int, permission: String): Boolean {
                val granted = super.permission(uid, permission)
                if (uid == installed.uid && permission == this@HmaUidPermissionProbeTest.permission) {
                    scan.cancel()
                }
                return granted
            }

            override fun packages(uid: Int): List<String> {
                if (uid == installed.uid) fail("The next Binder call ran after cancellation")
                return super.packages(uid)
            }
        }
        scan = launch { probe(calls).run(DangerousPackageVisibility.FULL) }
        scan.join()
        assertTrue(scan.isCancelled)
    }

    @Test fun `wrapped inventory and point query cancellation escape`() = runTest {
        val cancellation = { InvocationTargetException(InvocationTargetException(CancellationException("cancelled"))) }
        val calls = object : Calls() {
            override fun application(packageName: String, userId: Int): HmaUidPermissionPackage? = throw cancellation()
        }
        for (query in listOf(probe(Calls(), installations = { throw cancellation() }), probe(calls))) {
            try {
                query.run(DangerousPackageVisibility.FULL)
                fail("Cancellation was swallowed")
            } catch (_: CancellationException) { }
        }
    }

    @Test fun `Android 17 QPR2 and later skip UID permission queries`() = runTest {
        for (sdkFull in listOf(3_700_002, 3_700_003, 3_800_000)) {
            val calls = Calls()
            val result = probe(calls, caller.copy(sdk = sdkFull / 100000, sdkFull = sdkFull))
                .run(DangerousPackageVisibility.FULL)
            assertEquals(HmaCheckState.UNSUPPORTED, result.state)
            assertTrue(result.detail.contains("SDK_INT_FULL=$sdkFull"))
            assertTrue(result.uids.isEmpty())
            assertTrue(calls.trace.isEmpty())
        }
    }

    @Test fun `ordinary package filtering must never start the scan`() = runTest {
        val calls = Calls()
        assertEquals(HmaCheckState.PERMISSION_LIMITED, probe(calls).run(DangerousPackageVisibility.RESTRICTED).state)
        assertTrue(calls.trace.isEmpty())
    }

    @Test fun `unreviewed versions and instant permission definitions are unsupported`() = runTest {
        for (identity in listOf(caller.copy(sdk = 34, sdkFull = 0),
            caller.copy(sdk = 38, sdkFull = 3_800_000), caller.copy(nonInstantDefinitions = false))) {
            val calls = Calls()
            assertEquals(HmaCheckState.UNSUPPORTED, probe(calls, identity).run(DangerousPackageVisibility.FULL).state)
            assertTrue(calls.trace.isEmpty())
        }
    }

    @Test fun `INTERNET alone does not create a candidate`() = runTest {
        val calls = object : Calls() {
            override fun permission(uid: Int, permission: String) = permission == "android.permission.INTERNET"
        }
        val result = probe(calls).run(DangerousPackageVisibility.FULL)
        assertEquals(HmaCheckState.CONSISTENT, result.state)
        assertTrue(result.uids.isEmpty())
    }

    @Test fun `visible shared UID associations veto the candidate`() = runTest {
        val calls = object : Calls() {
            override fun packages(uid: Int) = if (uid == 10043) listOf("visible.sibling") else super.packages(uid)
        }
        assertEquals(HmaCheckState.CONSISTENT, probe(calls).run(DangerousPackageVisibility.FULL).state)
    }

    @Test fun `an association appearing during verification is inconclusive`() = runTest {
        val calls = object : Calls() {
            var reads = 0
            override fun packages(uid: Int): List<String> =
                if (uid == 10043 && ++reads > 1) listOf("installed.now") else super.packages(uid)
        }
        val result = probe(calls).run(DangerousPackageVisibility.FULL)
        assertEquals(HmaCheckState.INCONCLUSIVE, result.state)
        assertTrue(result.uids.isEmpty())
    }

    @Test fun `permission revoked during verification is not absence`() = runTest {
        val calls = object : Calls() {
            var reads = 0
            override fun permission(uid: Int, permission: String): Boolean =
                if (uid == 10043 && permission == this@HmaUidPermissionProbeTest.permission && ++reads > 1) false
                else super.permission(uid, permission)
        }
        assertEquals(HmaCheckState.INCONCLUSIVE, probe(calls).run(DangerousPackageVisibility.FULL).state)
    }

    @Test fun `failed trailing control drops positive claims`() = runTest {
        val calls = object : Calls() {
            var reads = 0
            override fun packages(uid: Int): List<String> =
                if (uid == caller.uid && ++reads > 1) emptyList() else super.packages(uid)
        }
        val result = probe(calls).run(DangerousPackageVisibility.FULL)
        assertEquals(HmaCheckState.INCONCLUSIVE, result.state)
        assertTrue(result.uids.isEmpty())
    }

    @Test fun `permission denial and missing methods remain explicit failures`() = runTest {
        for ((cause, state) in listOf(SecurityException() to HmaCheckState.PERMISSION_LIMITED,
            NoSuchMethodException() to HmaCheckState.UNAVAILABLE)) {
            val calls = object : Calls() {
                override fun permission(uid: Int, permission: String): Boolean {
                    if (uid != caller.uid) throw InvocationTargetException(cause)
                    return super.permission(uid, permission)
                }
            }
            assertEquals(state, probe(calls).run(DangerousPackageVisibility.FULL).state)
        }
    }

    @Test fun `a budget exhausted before the first UID stays partial`() = runTest {
        assertEquals(HmaCheckState.PARTIAL, probe(Calls(), budget = 0).run(DangerousPackageVisibility.FULL).state)
    }

    @Test fun `the candidate cap preserves verified hits and bounded coverage`() = runTest {
        val second = installed.copy(uid = 10044, packageName = "second.target")
        val calls = object : Calls() {
            override fun permission(uid: Int, permission: String): Boolean =
                uid == 10044 && permission == this@HmaUidPermissionProbeTest.permission || super.permission(uid, permission)
            override fun application(packageName: String, userId: Int): HmaUidPermissionPackage? =
                if (packageName == second.packageName) second else super.application(packageName, userId)
        }
        val result = probe(calls, limit = 1, installations = { listOf(installed, second) }).run(DangerousPackageVisibility.FULL)
        assertEquals(listOf(10043), result.uids)
        assertTrue(result.detail.contains("44/10000"))
        assertTrue(result.detail.contains("candidate limit reached=true"))
    }

    @Test fun `wrapped cancellation escapes the probe`() = runTest {
        val calls = object : Calls() {
            override fun packages(uid: Int): List<String> = throw InvocationTargetException(InvocationTargetException(CancellationException("cancelled")))
        }
        try {
            probe(calls).run(DangerousPackageVisibility.FULL)
            fail("Cancellation was swallowed")
        } catch (_: CancellationException) { }
    }
}
