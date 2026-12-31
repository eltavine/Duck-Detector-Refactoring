// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.zygisk.presentation.copy

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.features.zygisk.domain.ProcfsTimingSample
import com.eltavine.duckdetector.features.zygisk.domain.StartupProcfsTiming
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSemantic
import com.eltavine.duckdetector.features.zygisk.presentation.ZygiskCardModelMapper
import com.eltavine.duckdetector.features.zygisk.presentation.toDetectorReport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class StartupProcfsCopyTest {
    private val english = ZygiskEnglishResources.load()
    private val absent = List(2) { ProcfsTimingSample.ReferenceMissing(2) }

    @Test fun missingReferenceExplainedOnceWithoutHidingPartialSamples() {
        val unavailable = StartupProcfsTiming(absent, absent, absent)
        val line = english.render(unavailable.procfsLines().single())
        assertTrue(line, line.contains("/proc/self/numa_maps (errno=2)"))
        val mixed = unavailable.copy(ordinary = listOf(ProcfsTimingSample.Denied(false, 13)))
        val details = mixed.procfsLines().map(english::render)
        assertTrue(details[1], details[1].contains("Permission limited (maps errno=13) | Unavailable"))
        assertTrue(details[2], details[2].contains("numa_maps errno=2"))
    }

    @Test fun mixedObservationsSurviveExportOnlyUnderMethods() {
        val timing = StartupProcfsTiming(
            plain = listOf(ProcfsTimingSample.Pair(80, 90, 7, 8), ProcfsTimingSample.Denied(false, 13)),
            appZygote = absent,
            ordinary = absent,
        )
        val detail = timing.procfsLines().joinToString("\n", transform = english::render)
        val method = testMethod(
            ZygiskMethod.STARTUP_PROCFS_TIMING, ZygiskMethodSemantic.StartupProcfs(timing),
            summary = timing.state.label, detail = detail,
        )
        val mapper = ZygiskCardModelMapper()
        val baseline = mapper.map(testReport())
        val card = mapper.map(testReport(methods = listOf(method)))
        assertEquals(baseline.signalRows, card.signalRows)
        assertEquals(baseline.status, card.status)
        val blocks = card.toDetectorReport().blocks.filterIsInstance<ReportBlock.Rows>()
        val row = blocks.single { it.title == "Methods" }.rows.single { it.label == method.label }
        assertEquals("Permission limited", row.value)
        assertEquals(detail, row.detail)
        assertTrue(detail.contains("-10 ns · ino 7/8"))
        assertTrue(detail.contains("maps errno=13"))
    }

    @Test fun earlierTimestampsKeepSupportStyleAndRawOrder() {
        val earlier = List(2) { ProcfsTimingSample.Pair(30, 10, 5, 9) }
        val timing = StartupProcfsTiming(earlier, earlier, earlier)
        val row = ZygiskMethodCopyMapper().map(testReport(methods = listOf(
            testMethod(ZygiskMethod.STARTUP_PROCFS_TIMING, ZygiskMethodSemantic.StartupProcfs(timing)),
        ))).first()
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), row.status)
        assertEquals("Earlier maps ctime", english.render(row.value))
        assertTrue(english.render(row.detail[1]).contains("20 ns · ino 5/9"))
        assertTrue(english.render(row.detail.last()).contains("Unscored"))
    }
}
