// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.dangerousapps.data.probes

import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsCatalog
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusComparisonLimit
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusQueryScope
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusSettingState
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import kotlin.coroutines.cancellation.CancellationException

class OplusDebugPackageProbeTest {
    private val target = "org.frknkrc44.hma_oss"
    private val other = "app.personal.hidden"
    private val callerName = "test.caller"
    private val baseline = (1..90).map { "system.app$it" }.toSet() + callerName

    private inner class Calls(var raw: String? = other) : OplusDebugPackagePlatform {
        override val caller = callerName
        var candidate = true
        var reads = 0
        var lists = 0
        val queries = mutableListOf<String>()
        var read: () -> String? = { raw }
        var inventory = { baseline }
        var query: (String) -> Boolean = { it in baseline }
        var profile = { true }

        override fun isCandidate() = candidate
        override fun setting(): String? { reads++; return read() }
        override fun installedPackages(): Set<String> { lists++; return inventory() }
        override fun visible(packageName: String): Boolean { queries += packageName; return query(packageName) }
        override fun singleVisibleProfile() = profile()

        suspend fun scan(
            visibility: DangerousPackageVisibility = DangerousPackageVisibility.FULL,
            low: Boolean = false,
            applications: Set<String> = baseline,
        ) = OplusDebugPackageProbe(this).run(visibility, low, applications)
    }

    @Test fun vendorGateSkipsOtherDevicesWithoutReadingSettingsOrPackages() = runTest {
        assertTrue(isOplusCandidate("OnePlus", "unknown"))
        assertTrue(isOplusCandidate("unknown", "OPPO"))
        assertTrue(isOplusCandidate("realme", "OPLUS"))
        assertFalse(isOplusCandidate("oppo.test", "google"))
        val calls = Calls(target).apply { candidate = false }
        assertEquals(OplusSettingState.UNSUPPORTED, calls.scan().state)
        assertEquals(0, calls.reads + calls.lists + calls.queries.size)
    }

    @Test fun emptyInvalidOversizeAndInaccessibleSettingsNeverBecomeCleanOrTriggerPm() = runTest {
        val cases = listOf(
            Calls(null) to OplusSettingState.EMPTY,
            Calls(" \t ") to OplusSettingState.EMPTY,
            Calls(",,") to OplusSettingState.INVALID,
            Calls("x..y,1abc.bad,.abc,abc.,a.0,foo.Bar/Service,abc." + "a".repeat(220)) to OplusSettingState.INVALID,
            Calls("a".repeat(OplusDebugPackageProbe.MAX_CHARS + 1)) to OplusSettingState.TOO_LARGE,
            Calls().apply { read = { throw SecurityException(other) } } to OplusSettingState.PERMISSION_DENIED,
            Calls().apply { read = { error(other) } } to OplusSettingState.UNAVAILABLE,
        )
        for ((calls, state) in cases) {
            val result = calls.scan()
            assertEquals(state, result.state)
            assertTrue(result.incomplete)
            assertFalse(result.needsReview)
            assertFalse(result.toString().contains(other))
            assertEquals(0, calls.lists + calls.queries.size)
        }
    }

    @Test fun declaredQueriesExactlyMatchTheFeatureManifestAndCatalog() {
        val xml = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
            .newDocumentBuilder().parse(File("src/main/AndroidManifest.xml"))
        val nodes = xml.getElementsByTagName("package")
        val names = (0 until nodes.length).map {
            nodes.item(it).attributes.getNamedItemNS("http://schemas.android.com/apk/res/android", "name").nodeValue
        }
        assertEquals(4, nodes.length)
        assertEquals(OplusDebugPackageProbe.DECLARED_PACKAGES, names.toSet())
        assertTrue(names.all { it in DangerousAppsCatalog.targetByPackage })
        assertEquals(0, xml.getElementsByTagName("uses-permission").length)
    }

    @Test fun scopedModeMatchesTheWholeCatalogButOnlyQueriesDeclaredNames() = runTest {
        val extra = "com.topjohnwu.magisk"
        val raw = " $target , $other, $target, $extra,${target.uppercase()},$target.extra,broken/name,,"
        for (visibility in DangerousPackageVisibility.entries) {
            val calls = Calls(raw)
            val result = calls.scan(visibility, low = visibility == DangerousPackageVisibility.FULL)
            assertEquals(listOf(target, extra), result.matchedPackages)
            assertEquals(OplusQueryScope.DECLARED, result.scope)
            assertEquals(listOf(callerName, target, callerName), calls.queries)
            assertEquals(0, calls.lists)
            assertEquals(listOf(target), result.missingTargets)
            assertEquals(1, result.missingCount)
            assertTrue(result.visibilityMismatch)
            assertTrue(OplusComparisonLimit.MALFORMED_ENTRY in result.limits)
        }
    }

    @Test fun unrelatedScopedRecordDoesNotTriggerAnyPackageCallsOrWarning() = runTest {
        val calls = Calls()
        val result = calls.scan(DangerousPackageVisibility.RESTRICTED)
        assertFalse(result.needsReview)
        assertEquals(0, calls.lists + calls.queries.size)
        assertEquals(0, result.comparedCount)
    }

    @Test fun fullModeComparesEveryDistinctValidNameAndRetainsOnlyCatalogIdentities() = runTest {
        val visible = "org.example.visible"
        val calls = Calls("$other,$visible,$target,$other").apply {
            inventory = { baseline + visible + target }
            query = { it in inventory() }
        }
        val result = calls.scan(applications = baseline + visible + target)
        assertEquals(OplusQueryScope.FULL, result.scope)
        assertEquals(1, calls.lists)
        assertEquals(listOf(callerName, target, other, visible, callerName), calls.queries)
        assertEquals(3, result.comparedCount)
        assertEquals(1, result.missingCount)
        assertTrue(result.missingTargets.isEmpty())
        assertEquals(listOf(target), result.matchedPackages)
        assertTrue(result.visibilityMismatch)
        assertFalse(result.toString().contains(other))
        assertFalse(result.toString().contains(visible))
    }

    @Test fun ordinarySideloadVisibleToPmDoesNotWarn() = runTest {
        val result = Calls().apply {
            inventory = { baseline + other }
            query = { it in inventory() }
        }.scan(applications = baseline + other)
        assertFalse(result.incomplete)
        assertFalse(result.needsReview)
        assertEquals(1, result.comparedCount)
    }

    @Test fun anyPositivePmViewVetoesMissingAndDisagreementStaysPartial() = runTest {
        val results = listOf(
            Calls().apply { query = { true } }.scan(),
            Calls().apply { inventory = { baseline + other } }.scan(),
            Calls().scan(applications = baseline + other),
        )
        for (result in results) {
            assertFalse(result.needsReview)
            assertEquals(0, result.missingCount)
            assertTrue(OplusComparisonLimit.PM_DISAGREEMENT in result.limits)
        }
    }

    @Test fun failedListOrMissingCallerCannotStartBroadComparisons() = runTest {
        val cases = listOf(
            Calls().apply { inventory = { baseline - callerName } } to OplusComparisonLimit.INVENTORY_INVALID,
            Calls().apply { inventory = { setOf(callerName) } } to OplusComparisonLimit.INVENTORY_INVALID,
            Calls().apply { inventory = { throw SecurityException() } } to OplusComparisonLimit.PERMISSION_DENIED,
            Calls().apply { inventory = { error(other) } } to OplusComparisonLimit.QUERY_FAILED,
            Calls().apply { query = { false } } to OplusComparisonLimit.CALLER_MISSING,
        )
        for ((calls, limit) in cases) {
            val result = calls.scan()
            assertTrue(limit in result.limits)
            assertFalse(result.needsReview)
            assertFalse(other in calls.queries)
        }
    }

    @Test fun deniedAndFailedLookupsKeepCatalogMatchesButCannotCountAsMissing() = runTest {
        for ((failure, limit) in listOf(
            SecurityException() to OplusComparisonLimit.PERMISSION_DENIED,
            IllegalStateException(other) to OplusComparisonLimit.QUERY_FAILED,
        )) {
            val calls = Calls("$target,$other").apply {
                query = { if (it == target) throw failure else true }
            }
            val result = calls.scan()
            assertEquals(listOf(target), result.matchedPackages)
            assertEquals(0, result.missingCount)
            assertEquals(setOf(limit), result.limits)
            assertFalse(other in calls.queries)
        }
    }

    @Test fun malformedListStillMatchesExactTargetsWithoutBroadQueries() = runTest {
        val calls = Calls("bad/name,$other,$target")
        val result = calls.scan()
        assertEquals(OplusQueryScope.DECLARED, result.scope)
        assertEquals(listOf(target), result.matchedPackages)
        assertEquals(0, calls.lists)
        assertFalse(other in calls.queries)
        assertTrue(OplusComparisonLimit.MALFORMED_ENTRY in result.limits)
    }

    @Test fun secondaryUserOrUnknownProfileCannotElevateAnUnmonitoredName() = runTest {
        for (calls in listOf(Calls().apply { profile = { false } }, Calls().apply { profile = { error(other) } })) {
            val result = calls.scan()
            assertEquals(1, result.missingCount)
            assertFalse(result.needsReview)
            assertTrue(OplusComparisonLimit.PROFILE_AMBIGUOUS in result.limits)
        }
    }

    @Test fun settingChangesOrRecheckFailuresInvalidateMissingEvidence() = runTest {
        val changed = Calls(target).apply { read = { if (reads == 1) raw else null } }
        val denied = Calls(target).apply { read = { if (reads == 1) raw else throw SecurityException() } }
        for (calls in listOf(changed, denied)) {
            val result = calls.scan()
            assertEquals(OplusSettingState.UNSTABLE, result.state)
            assertEquals(OplusQueryScope.NONE, result.scope)
            assertFalse(result.needsReview)
            assertEquals(0, result.missingCount)
            assertTrue(result.incomplete)
        }
    }

    @Test fun catalogOnlyMatchAlsoRequiresAStableSetting() = runTest {
        val result = Calls("com.topjohnwu.magisk").apply {
            read = { if (reads == 1) raw else other }
        }.scan(DangerousPackageVisibility.RESTRICTED)
        assertTrue(result.matchedPackages.isEmpty())
        assertTrue(OplusComparisonLimit.SETTING_CHANGED in result.limits)
        assertFalse(result.needsReview)
    }

    @Test fun failedClosingControlDropsAllMissingEvidence() = runTest {
        val result = Calls().apply { query = { queries.size == 1 } }.scan()
        assertEquals(0, result.missingCount)
        assertFalse(result.needsReview)
        assertTrue(OplusComparisonLimit.CALLER_MISSING in result.limits)
    }

    @Test fun missingCallerInTheApplicationBaselineNeverAllowsFullQueries() = runTest {
        val calls = Calls()
        val result = calls.scan(applications = emptySet())
        assertEquals(OplusQueryScope.DECLARED, result.scope)
        assertEquals(0, calls.lists)
        assertFalse(result.needsReview)
    }

    @Test fun oversizedInventoryBoundsIpcAndPrioritizesCatalogNames() = runTest {
        val names = (0..OplusDebugPackageProbe.MAX_QUERIES).joinToString(",") { "example.p$it" }
        val calls = Calls("$names,$target")
        val result = calls.scan()
        assertEquals(OplusDebugPackageProbe.MAX_QUERIES + 2, calls.queries.size)
        assertTrue(OplusComparisonLimit.QUERY_LIMIT in result.limits)
        assertEquals(listOf(target), result.missingTargets)
    }

    @Test fun cancellationPropagatesAndStopsFurtherCalls() = runTest {
        val failure = CancellationException()
        val calls = Calls().apply { read = { throw failure } }
        try {
            calls.scan()
            fail("Cancellation lost")
        } catch (caught: CancellationException) {
            assertSame(failure, caught)
        }
        val querying = Calls("$target,$other")
        val job = launch {
            querying.query = { if (it == target) cancel(); true }
            querying.scan()
            fail("Continued after cancellation")
        }
        job.join()
        assertTrue(job.isCancelled)
        assertEquals(listOf(callerName, target), querying.queries)
    }
}
