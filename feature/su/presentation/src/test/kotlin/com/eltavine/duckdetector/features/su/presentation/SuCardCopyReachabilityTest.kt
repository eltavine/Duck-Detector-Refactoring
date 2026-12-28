package com.eltavine.duckdetector.features.su.presentation

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.su.domain.SuFailureKind
import com.eltavine.duckdetector.features.su.domain.SuMethodDetail
import com.eltavine.duckdetector.features.su.domain.SuMethodKind
import com.eltavine.duckdetector.features.su.domain.SuMethodOutcome
import com.eltavine.duckdetector.features.su.domain.SuMethodSummaryKind
import com.eltavine.duckdetector.features.su.domain.SuStage
import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SuCardCopyReachabilityTest {

    private fun reachableCopies() = listOf(
        suCopy(stage = SuStage.LOADING),
        suCopy(stage = SuStage.FAILED, errorMessage = null),
        suCopy(
            stage = SuStage.FAILED,
            errorMessage = "SU scan failed.",
            failureKind = SuFailureKind.SCAN_FAILED,
        ),
        suCopy(),
        suCopy(nativeAvailable = false),
        suCopy(selfContext = "", nativeAvailable = false),
        suCopy(selfContext = "", selfContextAbnormal = true),
        suCopy(daemons = listOf(suDaemon("magiskd"), suDaemon("kernelsu"), suDaemon("apatch"))),
        suCopy(suBinaries = listOf("/system/bin/su")),
        suCopy(methods = allMethodShapes()),
    )

    private fun allMethodShapes() = listOf(
        suMethod(kind = SuMethodKind.DAEMON_SCAN, summaryKind = SuMethodSummaryKind.DAEMON_NAMES, summary = "magiskd"),
        suMethod(kind = SuMethodKind.FILE_SCAN, summaryKind = SuMethodSummaryKind.CLEAN),
        suMethod(kind = SuMethodKind.FILE_SCAN, summaryKind = SuMethodSummaryKind.PARTIAL, outcome = SuMethodOutcome.SUPPORT),
        suMethod(kind = SuMethodKind.FILE_SCAN, summaryKind = SuMethodSummaryKind.SU_FOUND, outcome = SuMethodOutcome.DETECTED),
        suMethod(kind = SuMethodKind.NATIVE_SYSCALL, summaryKind = SuMethodSummaryKind.ROOT_CONTEXT, outcome = SuMethodOutcome.DETECTED),
        suMethod(kind = SuMethodKind.NATIVE_SYSCALL, summaryKind = SuMethodSummaryKind.FALLBACK_ABNORMAL, outcome = SuMethodOutcome.DETECTED),
        suMethod(kind = SuMethodKind.NATIVE_SYSCALL, summaryKind = SuMethodSummaryKind.FALLBACK_CONTEXT, outcome = SuMethodOutcome.SUPPORT),
        suMethod(kind = SuMethodKind.NATIVE_SYSCALL, summaryKind = SuMethodSummaryKind.UNAVAILABLE, outcome = SuMethodOutcome.SUPPORT),
        suMethod(kind = SuMethodKind.NATIVE_SYSCALL, summaryKind = SuMethodSummaryKind.NORMAL),
        suMethod(kind = SuMethodKind.NATIVE_LIBRARY, summaryKind = SuMethodSummaryKind.LOADED),
        suMethod(kind = SuMethodKind.UNKNOWN, summaryKind = SuMethodSummaryKind.UNKNOWN, label = "raw", summary = "raw"),
        suMethod(kind = SuMethodKind.FILE_SCAN, detailFacts = SuMethodDetail.RawLines(listOf("/system/bin/su"))),
        suMethod(
            kind = SuMethodKind.FILE_SCAN,
            detailFacts = SuMethodDetail.UnobservedPaths(unobservableCount = 1, totalCount = 5),
        ),
        suMethod(
            kind = SuMethodKind.NATIVE_SYSCALL,
            detailFacts = SuMethodDetail.Native(
                selfContext = "u:r:untrusted_app:s0",
                nativeAvailable = true,
                checkedProcessCount = 180,
                deniedProcessCount = 9,
                suspiciousProcesses = listOf("u:r:magisk:s0"),
            ),
        ),
        suMethod(
            kind = SuMethodKind.NATIVE_SYSCALL,
            detailFacts = SuMethodDetail.Native(
                selfContext = "u:r:untrusted_app:s0",
                nativeAvailable = true,
                checkedProcessCount = 180,
                deniedProcessCount = 9,
            ),
        ),
        suMethod(
            kind = SuMethodKind.NATIVE_SYSCALL,
            detailFacts = SuMethodDetail.Native(
                selfContext = "u:r:untrusted_app:s0",
                nativeAvailable = false,
                suspiciousProcesses = listOf("u:r:magisk:s0"),
            ),
        ),
        suMethod(
            kind = SuMethodKind.NATIVE_SYSCALL,
            detailFacts = SuMethodDetail.Native(
                selfContext = "u:r:untrusted_app:s0",
                nativeAvailable = false,
            ),
        ),
        suMethod(
            kind = SuMethodKind.NATIVE_SYSCALL,
            detailFacts = SuMethodDetail.Native(
                nativeAvailable = true,
                checkedProcessCount = 180,
                deniedProcessCount = 9,
                suspiciousProcesses = listOf("u:r:magisk:s0"),
            ),
        ),
        suMethod(
            kind = SuMethodKind.NATIVE_SYSCALL,
            detailFacts = SuMethodDetail.Native(
                nativeAvailable = true,
                checkedProcessCount = 180,
                deniedProcessCount = 9,
            ),
        ),
    )

    @Test
    fun `every su copy key is reachable from mapper output`() {
        val reached = buildSet<CopyKey> { reachableCopies().forEach { copy -> copy.allKeys().forEach(::add) } }
        val expected = SuCopyKey.entries.toSet()
        val missing = expected - reached
        val unexpected = reached - expected

        assertEquals("Missing keys: $missing", emptySet<CopyKey>(), missing)
        assertEquals("Unexpected keys: $unexpected", emptySet<CopyKey>(), unexpected)
        assertEquals(expected, reached)
    }

    @Test
    fun `all mapper outputs bind only su owned keys`() {
        reachableCopies().forEach { copy ->
            copy.allKeys().forEach { key ->
                assertTrue("Unexpected key $key", key is SuCopyKey)
            }
        }
    }

    @Test
    fun `ui summary heading labels remain feature resources not copy keys`() {
        assertTrue(SuCopyKey.entries.none { it.name.startsWith("SECTION_") })
    }

    @Test
    fun `reachable copies expose title and section-ready rows`() {
        reachableCopies().forEach { copy ->
            assertEquals(UiText.Message(SuCopyKey.TITLE), copy.title)
            assertEquals(4, copy.headerFacts.size)
            assertEquals(2, copy.artifactRows.size)
            assertEquals(3, copy.contextRows.size)
            assertEquals(4, copy.scanRows.size)
            assertTrue(copy.impactItems.isNotEmpty())
        }
    }
}
