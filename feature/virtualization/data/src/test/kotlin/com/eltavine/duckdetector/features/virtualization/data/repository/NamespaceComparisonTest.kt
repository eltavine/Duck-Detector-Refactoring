// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.virtualization.data.repository

import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessProfile
import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessSnapshot
import com.eltavine.duckdetector.capability.helperprocess.data.VirtualizationNativeSnapshot
import com.eltavine.duckdetector.features.virtualization.data.probes.UidIdentityProbeResult
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationMethodOutcome
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalSeverity
import com.eltavine.duckdetector.features.virtualization.domain.countArg
import com.eltavine.duckdetector.features.virtualization.domain.message
import com.eltavine.duckdetector.features.virtualization.domain.rawArg
import com.eltavine.duckdetector.features.virtualization.domain.textArg
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NamespaceComparisonTest {
    private val main = VirtualizationProcessInfo(pidNamespace = "pid:[4026531836]",
        processStatus = "NSpid:\t140\nNStgid:\t140")
    private val identity = UidIdentityProbeResult(uid = 10041, applicationUid = 10041, packageName = "org.example")
    private val native = VirtualizationNativeSnapshot(available = true, mountNamespaceInode = "mnt:[5]")
    private val peer = HelperProcessSnapshot(available = true, nativeAvailable = true,
        uid = 10041, packageName = "org.example", pidNamespace = "pid:[4026531836]", mountNamespaceInode = "mnt:[6]")

    @Test fun mountSeparationWithoutAnchorEvidenceRemainsContext() {
        val result = compareNamespaces(main, identity, native, peer)
        assertFalse(result.limited)
        assertTrue(result.signals.isEmpty())
        assertEquals(VirtualizationMethodOutcome.INFO, result.methods.last().outcome)
        assertTrue(result.methods.last().summary.contains("Different"))
    }

    @Test fun verifiedSameUidWithNoAnchorsDoesNotGenerateALegacyDriftWarning() = runBlocking {
        val report = repository(nativeSnapshot = native, remoteSnapshot = peer,
            uidIdentityResult = identity, processInfo = main).scanInternal()
        assertTrue(report.consistencyRows.none { it.id.startsWith("virt_namespace_drift_") })
    }

    @Test fun stackDepthRequiresTwoConsistentLeaderVectors() {
        assertEquals(1, pidDepth(main.processStatus))
        val status = "NSpid: 91 1\nNStgid: 91 1"
        assertEquals(2, pidDepth(status))
        val nested = compareNamespaces(main.copy(processStatus = status), identity, native, peer)
        assertEquals(VirtualizationSignalSeverity.INFO, nested.signals.single().severity)
        for (text in listOf(null, "", "NSpid: 4", "$status\n$status", "NSpid: 4\nNStgid: 5",
                "NSpid: 0\nNStgid: 0", "NSpid: +4\nNStgid: +4")) assertNull(pidDepth(text))
    }

    @Test fun pidDifferenceNeedsSamePackageAndUidAndValidNamespaceLinks() {
        val other = peer.copy(pidNamespace = "pid:[45]")
        assertEquals(VirtualizationSignalSeverity.WARNING, compareNamespaces(main, identity, native, other).signals.single().severity)
        for (invalid in listOf(other.copy(profile = HelperProcessProfile.ISOLATED), other.copy(uid = 10100),
            other.copy(packageName = "wrong"), other.copy(available = false), other.copy(pidNamespace = "pid:[0]"),
            other.copy(pidNamespace = "pid:[4294967296]"), other.copy(pidNamespace = "errno=13"))) {
            val result = compareNamespaces(main, identity, native, invalid)
            assertTrue(result.limited)
            assertTrue(result.signals.isEmpty())
        }
    }

    @Test fun namespaceMethodsAndSignalsCarryTypedCopy() {
        val result = compareNamespaces(main, identity, native, peer)
        val pid = result.methods.first()
        assertEquals(message(VirtualizationCopyId.METHOD_PID_NAMESPACE), pid.labelCopy)
        assertEquals(message(VirtualizationCopyId.NAMESPACE_SUMMARY_SAME), pid.summaryCopy)
        assertEquals(
            message(
                VirtualizationCopyId.NAMESPACE_PID_DETAIL_PAIRED,
                textArg(message(VirtualizationCopyId.VALUE_YES)),
                rawArg("pid:[4026531836]"),
                rawArg("pid:[4026531836]"),
                countArg(1),
            ),
            pid.detailCopy,
        )
        val mount = result.methods.last()
        assertEquals(message(VirtualizationCopyId.METHOD_MOUNT_NAMESPACE), mount.labelCopy)
        assertEquals(message(VirtualizationCopyId.NAMESPACE_SUMMARY_DIFFERENT), mount.summaryCopy)
        assertEquals(
            message(
                VirtualizationCopyId.NAMESPACE_MOUNT_DETAIL_PAIRED,
                textArg(message(VirtualizationCopyId.VALUE_YES)),
                rawArg("mnt:[5]"),
                rawArg("mnt:[6]"),
            ),
            mount.detailCopy,
        )

        val nested = compareNamespaces(
            main.copy(processStatus = "NSpid: 91 1\nNStgid: 91 1"),
            identity,
            native,
            peer,
        )
        val signal = nested.signals.single()
        assertEquals(message(VirtualizationCopyId.METHOD_PID_NAMESPACE), signal.labelCopy)
        assertEquals(message(VirtualizationCopyId.NAMESPACE_SIGNAL_MULTIPLE_PID_LEVELS), signal.valueCopy)
        assertEquals(
            message(
                VirtualizationCopyId.NAMESPACE_PID_DETAIL_PAIRED,
                textArg(message(VirtualizationCopyId.VALUE_YES)),
                rawArg("pid:[4026531836]"),
                rawArg("pid:[4026531836]"),
                countArg(2),
            ),
            signal.detailCopy,
        )

        val different = compareNamespaces(main, identity, native, peer.copy(pidNamespace = "pid:[45]"))
        val warning = different.signals.single()
        assertEquals(message(VirtualizationCopyId.NAMESPACE_SUMMARY_DIFFERENT), warning.valueCopy)
        assertEquals(
            message(
                VirtualizationCopyId.NAMESPACE_PID_DETAIL_PAIRED,
                textArg(message(VirtualizationCopyId.VALUE_YES)),
                rawArg("pid:[4026531836]"),
                rawArg("pid:[45]"),
                countArg(1),
            ),
            warning.detailCopy,
        )
    }
}
