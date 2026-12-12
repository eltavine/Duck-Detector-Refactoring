// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.selinux.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.selinux.domain.*
import org.junit.Assert.*
import org.junit.Test

class SelinuxSocketContextPresentationTest {
    @Test fun `recognized socket contexts are warning in row and card`() {
        val check = SelinuxCheckResult(method = SelinuxOracle.SOCKET_CONTEXT.label,
            oracle = SelinuxOracle.SOCKET_CONTEXT, status = "Privileged context recognized",
            isSecure = false, permissionDenied = false)
        val model = SelinuxCardModelMapper().map(SelinuxReport.loading().copy(stage = SelinuxStage.READY,
            mode = SelinuxMode.ENFORCING, methods = listOf(check)))
        assertEquals(DetectorStatus.warning(), model.status)
        assertEquals(DetectorStatus.warning(), model.methodRows.single().status)
        assertTrue(model.impactItems.any { it.text.contains("not active root privilege") })
        val unavailable = SelinuxCardModelMapper().map(SelinuxReport.loading().copy(stage = SelinuxStage.READY,
            mode = SelinuxMode.ENFORCING, methods = listOf(check.copy(isSecure = null, status = "Unavailable"))))
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), unavailable.methodRows.single().status)
    }
}
