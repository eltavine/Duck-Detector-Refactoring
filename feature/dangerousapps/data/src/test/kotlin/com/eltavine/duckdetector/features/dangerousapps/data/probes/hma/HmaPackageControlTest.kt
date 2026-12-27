// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.dangerousapps.data.probes.hma

import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import org.junit.Assert.assertEquals
import org.junit.Test

class HmaPackageControlTest {
    private val ok = PackageReply.MATCH
    private val absent = PackageReply.ABSENT

    @Test fun twoIndependentRepliesAndBothControlsAreRequired() {
        fun state(vararg replies: PackageReply) = evaluatePackageReplies(replies.toList()).state
        assertEquals(HmaCheckState.CONSISTENT, state(ok, absent, absent, ok))
        assertEquals(HmaCheckState.INCONSISTENT, state(ok, ok, ok, ok))
        assertEquals(HmaCheckState.INCONSISTENT, state(ok, PackageReply.WRONG_NAME, PackageReply.WRONG_NAME, ok))
        assertEquals(HmaCheckState.INCONCLUSIVE, state(ok, absent, ok, ok))
        assertEquals(HmaCheckState.INCONCLUSIVE, state(ok, PackageReply.WRONG_NAME, ok, ok))
        assertEquals(HmaCheckState.INCONCLUSIVE, state(ok, absent, ok))
        assertEquals(HmaCheckState.INCONCLUSIVE, state(ok, ok, ok, absent))
        assertEquals(HmaCheckState.PERMISSION_LIMITED, state(ok, PackageReply.DENIED, absent, ok))
        assertEquals(HmaCheckState.UNAVAILABLE, state(ok, PackageReply.ERROR, ok, ok))
    }

    @Test fun onlyCorrelateMarkersInsideASingleEligibleStack() {
        val observation = VisibilityStackObservation()
        assertEquals(HmaCheckState.INCONCLUSIVE, observation.result(true).state)
        val service = "com.android.server.pm.ComputerEngine"
        observation.observe(listOf(service))
        observation.observe(listOf("other.HookBridge"))
        assertEquals(HmaCheckState.CONSISTENT, observation.result(true).state)
        observation.observe(listOf(service, "other.HookBridge"))
        observation.observe(listOf(service, "other.HookBridge"))
        assertEquals(HmaCheckState.INCONCLUSIVE, observation.result(true).state)
        observation.beginQuery()
        observation.observe(listOf(service, "ezhooktool.xposed.HookChain"))
        assertEquals(HmaCheckState.INCONSISTENT, observation.result(true).state)
        assertEquals(HmaCheckState.UNSUPPORTED, observation.result(false).state)
    }
}
