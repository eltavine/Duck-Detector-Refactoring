// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.nativeroot.data.probes

import com.eltavine.duckdetector.features.nativeroot.data.native.NativeRootNativeSnapshot
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodOutcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ProcessIdentityChecksTest {
    private val clean = NativeRootMethodOutcome.CLEAN
    private val warning = NativeRootMethodOutcome.WARNING
    private val support = NativeRootMethodOutcome.SUPPORT
    private val normal = "Name:\tapp\nUid:\t10041\t10041\t10041\t10041"
    private val thread = longArrayOf(0, 10041, 10041, 10041)

    @Test fun credentialSourcesAndDifferentSavedUid() {
        assertEquals(clean, evaluateCredentials(normal, 10041, thread).outcome)
        assertEquals(warning, evaluateCredentials("Uid: 10041 10041 0 10041", 10041, thread).outcome)
        assertEquals(warning, evaluateCredentials(normal, 10041, longArrayOf(0, 10041, 0, 10041)).outcome)
        assertEquals(warning, evaluateCredentials(normal, 10040, thread).outcome)
        assertEquals(support, evaluateCredentials(normal, 10041, longArrayOf(13, 0, 0, 0)).outcome)
        assertEquals(support, evaluateCredentials(normal, 10041, null).outcome)
        assertEquals(warning, evaluateCredentials("", 10041, longArrayOf(0, 10041, 10041, 0)).outcome)
        assertEquals(warning, evaluateCredentials("Uid: 0 10041 10041 10041", 10041, null).outcome)
        assertEquals(support, evaluateCredentials(normal, -1, thread).outcome)
        assertEquals(support, evaluateCredentials(normal, 10041, longArrayOf(0, -1, 0, 0)).outcome)
    }

    @Test fun malformedStatusNeverMeansAgreement() {
        for (status in listOf("", "$normal\n$normal", "Uid: 1 2 3", "Uid: 0 0 0 -1",
                "Uid: 1 +2 3 4", "Uid: 0 0 0 4294967295")) {
            assertEquals(support, evaluateCredentials(status, 10041, thread).outcome)
        }
    }

    @Test fun packageNameOverlapRequiresARootProcessAndSystemApk() {
        val root = RootProcessSample(124, "example", 0, 0, 120, "org.example.app:remote --option")
        val app = PrivilegedPackage(10045, true, "/system/priv-app/Example/Example.apk")
        fun result(candidate: PrivilegedPackage?) = auditPrivilegedNames(listOf(root), 0) { name ->
            assertEquals("org.example.app", name)
            candidate
        }
        assertEquals(warning, result(app).outcome)
        assertEquals(support, result(null).outcome)
        assertEquals(support, result(app.copy(updated = true)).outcome)
        assertEquals(support, result(app.copy(uid = -1)).outcome)
        assertEquals(clean, result(app.copy(system = false)).outcome)
        assertEquals(clean, result(app.copy(source = "/oem/priv-app/E/E.apk")).outcome)
        assertEquals(clean, result(app.copy(source = "/vendor/priv-app/../E.apk")).outcome)
        assertEquals(support, auditPrivilegedNames(listOf(root.copy(cmdline = "")), 0) { error("no lookup") }.outcome)
        assertEquals(support, auditPrivilegedNames(emptyList(), 1) { error("no lookup") }.outcome)
        assertEquals(support, auditPrivilegedNames(listOf(root.copy(uid = 10045)), 0) { error("no lookup") }.outcome)
    }

    @Test fun duplicateProcessesAndBoundedLookups() {
        val candidates = (1..25).map { RootProcessSample(it, "test", 0, 0, 4, "org.example.p$it") }
        val queried = mutableListOf<String>()
        val result = auditPrivilegedNames(candidates + candidates, 0) {
            queried += it
            PrivilegedPackage(10234, false, "/data/app/example.apk")
        }
        assertEquals(support, result.outcome)
        assertEquals(24, queried.distinct().size)
        assertEquals(24, queried.size)
    }

    @Test fun socketCheckIsDomainScopedAndDoesNotInterpretUnknownFailuresAsDenial() {
        assertEquals(support, diagnosticSocketCheck("u:r:untrusted_app:s0", 38) { error("future API") }.outcome)
        for (domain in listOf("", "u:r:isolated_app:s0", "u:r:untrusted_app_x:s0", "u:r:priv_app:s0")) {
            assertEquals(support, diagnosticSocketCheck(domain, 36) { error("outside scope") }.outcome)
        }
        for (domain in listOf("u:r:untrusted_app:s0:c1,c20", "u:r:untrusted_app_32:s0", "u:r:untrusted_app_25:s0")) {
            assertEquals(clean, diagnosticSocketCheck(domain, 36) { SocketAttempt.DENIED to 13 }.outcome)
            assertEquals(warning, diagnosticSocketCheck(domain, 36) { SocketAttempt.OPENED to 0 }.outcome)
            assertEquals(warning, diagnosticSocketCheck(domain, 36) { SocketAttempt.CLOSE_ERROR to 9 }.outcome)
            assertEquals(support, diagnosticSocketCheck(domain, 36) { SocketAttempt.UNSUPPORTED to 93 }.outcome)
            assertEquals(support, diagnosticSocketCheck(domain, 36) { SocketAttempt.SECURITY_EXCEPTION to 0 }.outcome)
            assertEquals(support, diagnosticSocketCheck(domain, 36) { SocketAttempt.ERROR to 12 }.outcome)
        }
    }

    @Test fun onlyCompletePageObservationsCanBeCompared() {
        val main = NativeRootNativeSnapshot(available = true, kernelPatchSuperkeyAvailable = true,
            kernelPatchSuperkeyCheckedCount = 4)
        val negative = intArrayOf(4, 0, 1, 0)
        assertEquals(clean, comparePageResidency(main, negative).outcome)
        assertEquals(warning, comparePageResidency(main, intArrayOf(4, 2, 1, 0)).outcome)
        val hit = main.copy(kernelPatchSuperkeyHitCount = 2, kernelPatchSuperkey = true)
        assertEquals(warning, comparePageResidency(hit, negative).outcome)
        assertEquals(clean, comparePageResidency(hit, intArrayOf(4, 4, 1, 0)).outcome)
        assertEquals(support, comparePageResidency(main.copy(kernelPatchSuperkeyAvailable = false), negative).outcome)
        assertEquals(support, comparePageResidency(main.copy(kernelPatchSuperkey = true), negative).outcome)
        for (peer in listOf(null, intArrayOf(), intArrayOf(4, 0, 1), intArrayOf(4, 5, 1, 0),
                intArrayOf(4, -1, 1, 0), intArrayOf(3, 1, 1, 0), intArrayOf(4, 1, 0, 0), intArrayOf(1, 0, 0, 1))) {
            assertEquals(support, comparePageResidency(main, peer).outcome)
        }
        assertTrue(comparePageResidency(main, intArrayOf(1, 0, 0, 1)).detail.contains("seccomp"))
    }
}
