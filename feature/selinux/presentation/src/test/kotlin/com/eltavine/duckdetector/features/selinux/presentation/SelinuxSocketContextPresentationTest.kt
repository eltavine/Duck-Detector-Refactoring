// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.selinux.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.selinux.domain.*
import org.junit.Assert.*
import org.junit.Test

class SelinuxSocketContextPresentationTest {
    private fun check(vararg contexts: String) = SelinuxCheckResult(
        method = SelinuxOracle.SOCKET_CONTEXT.label, oracle = SelinuxOracle.SOCKET_CONTEXT,
        status = "Privileged context recognized", isSecure = false, permissionDenied = false,
        socketContextDetections = contexts.toList(),
    )

    private fun report(check: SelinuxCheckResult, mode: SelinuxMode = SelinuxMode.ENFORCING) =
        SelinuxReport.loading().copy(stage = SelinuxStage.READY, mode = mode, methods = listOf(check))

    @Test fun `root-tool contexts are danger in row card and impact`() {
        for (context in listOf("u:r:ksu:s0", "u:object_r:ksu_file:s0", "u:r:magisk:s0",
            "u:object_r:magisk_file:s0", "u:r:kp:s0")) {
            val model = SelinuxCardModelMapper().map(report(check(context)))
            assertEquals(DetectorStatus.danger(), model.status)
            assertEquals(DetectorStatus.danger(), model.methodRows.single().status)
            assertTrue(model.impactItems.any { it.status == DetectorStatus.danger() && it.text.contains(context) })
            assertTrue(model.verdict.contains("root-framework"))
            assertTrue(model.summary.contains("root-framework policy"))
            assertTrue(model.summary.contains(context))
            assertFalse(model.summary.contains("internally consistent"))
        }
    }

    @Test fun `instrumentation and container labels alone remain warning with explicit summary`() {
        for (context in listOf("u:object_r:lsposed_file:s0", "u:object_r:zygisk_file:s0",
            "u:object_r:yukizygisk_file:s0", "u:r:droidspacesd:s0", "u:r:adbroot:s0")) {
            val model = SelinuxCardModelMapper().map(report(check(context)))
            assertEquals(DetectorStatus.warning(), model.status)
            assertEquals(DetectorStatus.warning(), model.methodRows.single().status)
            assertTrue(model.impactItems.none { it.status == DetectorStatus.danger() })
            assertTrue(model.summary.contains("non-stock framework policy"))
            assertTrue(model.summary.contains(context))
            assertFalse(model.summary.contains("internally consistent"))
        }
    }

    @Test fun `mixed root and framework labels retain danger and both summary labels`() {
        val model = SelinuxCardModelMapper().map(report(check("u:object_r:lsposed_file:s0", "u:r:ksu:s0")))
        assertEquals(DetectorStatus.danger(), model.status)
        assertTrue(model.summary.contains("u:r:ksu:s0"))
        assertTrue(model.summary.contains("u:object_r:lsposed_file:s0"))
    }

    @Test fun `unknown enforcing mode does not erase a root finding`() {
        val model = SelinuxCardModelMapper().map(report(check("u:r:kp:s0"), SelinuxMode.UNKNOWN))
        assertEquals(DetectorStatus.danger(), model.status)
        assertTrue(model.summary.contains("u:r:kp:s0"))
        assertTrue(model.summary.contains("Netlink"))
    }

    @Test fun `unavailable and legacy records cannot become danger from labels or text alone`() {
        val unavailable = check("u:r:ksu:s0").copy(isSecure = null, status = "Unavailable")
        val model = SelinuxCardModelMapper().map(report(unavailable))
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), model.methodRows.single().status)
        assertTrue(model.impactItems.none { it.status == DetectorStatus.danger() })
        val legacy = SelinuxCardModelMapper().map(report(check().copy(details = "u:r:ksu:s0")))
        assertEquals(DetectorStatus.warning(), legacy.status)
        assertFalse(legacy.summary.contains("internally consistent"))
        assertFalse(legacy.verdict.contains("root-framework"))
    }
}
