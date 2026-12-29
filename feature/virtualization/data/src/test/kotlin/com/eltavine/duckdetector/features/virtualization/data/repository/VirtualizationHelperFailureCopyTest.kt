// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.virtualization.data.repository

import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessFailure
import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessFailureKind
import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessSnapshot
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.message
import com.eltavine.duckdetector.features.virtualization.domain.rawArg
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class VirtualizationHelperFailureCopyTest {
    private fun copyFor(kind: HelperProcessFailureKind, vararg args: String) =
        helperFailureCopy(
            HelperProcessSnapshot(
                available = false,
                failure = HelperProcessFailure(kind, args.toList()),
            ),
        )

    @Test
    fun mapsEveryTypedHelperFailureToItsCopyKey() {
        assertEquals(message(VirtualizationCopyId.METHOD_HELPER_TIMEOUT), copyFor(HelperProcessFailureKind.TIMEOUT))
        assertEquals(
            message(VirtualizationCopyId.METHOD_HELPER_NULL_BINDER),
            copyFor(HelperProcessFailureKind.NULL_BINDER),
        )
        assertEquals(
            message(VirtualizationCopyId.METHOD_HELPER_BIND_ATTEMPTS_EXHAUSTED),
            copyFor(HelperProcessFailureKind.BIND_ATTEMPTS_EXHAUSTED),
        )
        assertEquals(
            message(VirtualizationCopyId.METHOD_HELPER_BINDING_DIED),
            copyFor(HelperProcessFailureKind.BINDING_DIED),
        )
        assertEquals(
            message(VirtualizationCopyId.METHOD_HELPER_BIND_FAILED),
            copyFor(HelperProcessFailureKind.BIND_FAILED),
        )
    }

    @Test
    fun preservesHelperDiagnosticArguments() {
        assertEquals(
            message(
                VirtualizationCopyId.METHOD_HELPER_PROFILE_MISMATCH,
                rawArg("FULL"),
                rawArg("ISOLATED"),
            ),
            copyFor(HelperProcessFailureKind.PROFILE_MISMATCH, "FULL", "ISOLATED"),
        )
        assertEquals(
            message(
                VirtualizationCopyId.METHOD_HELPER_BINDER_CALL_FAILED_WITH_DETAIL,
                rawArg("remote failure"),
            ),
            copyFor(HelperProcessFailureKind.BINDER_CALL_FAILED, "remote failure"),
        )
        assertEquals(
            message(VirtualizationCopyId.METHOD_HELPER_BINDER_CALL_FAILED),
            copyFor(HelperProcessFailureKind.BINDER_CALL_FAILED),
        )
    }

    @Test
    fun rawOrIncompleteFailureDoesNotInventLocalizedText() {
        assertNull(helperFailureCopy(HelperProcessSnapshot(available = false, errorDetail = "raw failure")))
        assertNull(copyFor(HelperProcessFailureKind.PROFILE_MISMATCH, "FULL"))
        assertEquals(
            message(VirtualizationCopyId.METHOD_HELPER_BINDER_CALL_FAILED),
            copyFor(HelperProcessFailureKind.BINDER_CALL_FAILED, ""),
        )
    }
}
