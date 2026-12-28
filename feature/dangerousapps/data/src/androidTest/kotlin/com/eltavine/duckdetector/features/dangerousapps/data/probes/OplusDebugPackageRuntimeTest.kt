// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.dangerousapps.data.probes

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.eltavine.duckdetector.features.dangerousapps.data.repository.PackageVisibilityChecker
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusQueryScope
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusSettingState
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Assume.assumeFalse
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class OplusDebugPackageRuntimeTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val platform = AndroidOplusDebugPackagePlatform(context)

    @Test fun otherVendorsSkipTheSetting() = runBlocking {
        assumeFalse(platform.isCandidate())
        val result = OplusDebugPackageProbe(context).run(DangerousPackageVisibility.RESTRICTED, false, emptySet())
        assertEquals(OplusSettingState.UNSUPPORTED, result.state)
        assertFalse(result.needsReview)
    }

    /** Opt-in disposable emulator fixture. Only the OEM gate is substituted. */
    @Test fun settingFixture() = runBlocking {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("oplusFixture") == "true")
        val full = args.getString("expectFull") == "true"
        val visible = args.getString("expectVisible") == "true"
        val inventory = PackageVisibilityChecker.inspect(context)
        val fixture = object : OplusDebugPackagePlatform by platform {
            override fun isCandidate() = true
        }
        val target = "org.frknkrc44.hma_oss"
        val result = OplusDebugPackageProbe(fixture).run(
            inventory.visibility, inventory.suspiciouslyLow, inventory.packageNames,
        )
        assertEquals(OplusSettingState.AVAILABLE, result.state)
        assertEquals(if (full) OplusQueryScope.FULL else OplusQueryScope.DECLARED, result.scope)
        assertEquals(listOf(target), result.matchedPackages)
        assertEquals(if (visible) emptyList() else listOf(target), result.missingTargets)
        assertEquals(if (full) 2 else 1, result.comparedCount)
        assertEquals(result.comparedCount - (if (visible) 1 else 0), result.missingCount)
        assertEquals(full || !visible, result.visibilityMismatch)
        assertFalse(result.toString().contains("app.example.fixture"))
        assertTrue(result.limits.isEmpty())
    }
}
