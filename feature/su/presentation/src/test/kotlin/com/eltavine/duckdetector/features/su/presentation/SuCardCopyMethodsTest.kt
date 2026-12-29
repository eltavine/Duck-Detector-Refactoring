package com.eltavine.duckdetector.features.su.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.su.domain.SuMethodDetail
import com.eltavine.duckdetector.features.su.domain.SuMethodKind
import com.eltavine.duckdetector.features.su.domain.SuMethodOutcome
import com.eltavine.duckdetector.features.su.domain.SuMethodResult
import com.eltavine.duckdetector.features.su.domain.SuMethodSummaryKind
import com.eltavine.duckdetector.features.su.domain.SuStage
import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SuCardCopyMethodsTest {

    @Test
    fun `loading and failed method rows use four typed placeholder kinds`() {
        val expectedKinds = listOf(
            SuCopyKey.METHOD_LABEL_DAEMON_SCAN,
            SuCopyKey.METHOD_LABEL_FILE_SCAN,
            SuCopyKey.METHOD_LABEL_NATIVE_SYSCALL,
            SuCopyKey.METHOD_LABEL_NATIVE_LIBRARY,
        )

        val loading = suCopy(stage = SuStage.LOADING).methodRows
        assertEquals(expectedKinds, loading.map { copyKeyOf(it.label) })
        loading.forEach { row ->
            assertEquals(UiText.Message(SuCopyKey.VALUE_PENDING), row.value)
            assertEquals(DetectorStatus.info(InfoKind.SUPPORT), row.status)
            assertNull(row.detail)
        }

        val failed = suCopy(stage = SuStage.FAILED, errorMessage = "ignored by placeholder").methodRows
        assertEquals(expectedKinds, failed.map { copyKeyOf(it.label) })
        failed.forEach { row ->
            assertEquals(UiText.Message(SuCopyKey.VALUE_FAILED), row.value)
            assertEquals(DetectorStatus.info(InfoKind.ERROR), row.status)
            assertNull(row.detail)
        }
    }

    @Test
    fun `ready method labels come from typed kind while unknown kind keeps raw label`() {
        val results = listOf(
            suMethod(kind = SuMethodKind.DAEMON_SCAN, label = "daemonScan"),
            suMethod(kind = SuMethodKind.FILE_SCAN, label = "fileScan"),
            suMethod(kind = SuMethodKind.NATIVE_SYSCALL, label = "nativeSyscall"),
            suMethod(kind = SuMethodKind.NATIVE_LIBRARY, label = "nativeLibrary"),
            suMethod(kind = SuMethodKind.UNKNOWN, label = "thirdPartyProbe /raw"),
        )
        val rows = suCopy(methods = results).methodRows

        assertEquals(
            listOf(
                UiText.Message(SuCopyKey.METHOD_LABEL_DAEMON_SCAN),
                UiText.Message(SuCopyKey.METHOD_LABEL_FILE_SCAN),
                UiText.Message(SuCopyKey.METHOD_LABEL_NATIVE_SYSCALL),
                UiText.Message(SuCopyKey.METHOD_LABEL_NATIVE_LIBRARY),
                UiText.Literal("thirdPartyProbe /raw"),
            ),
            rows.map { it.label },
        )
    }

    @Test
    fun `ready method summaries cover every typed value and preserve daemon names raw`() {
        val visible = listOf(
            SuMethodSummaryKind.CLEAN to SuCopyKey.METHOD_SUMMARY_CLEAN,
            SuMethodSummaryKind.PARTIAL to SuCopyKey.METHOD_SUMMARY_PARTIAL,
            SuMethodSummaryKind.SU_FOUND to SuCopyKey.METHOD_SUMMARY_SU_FOUND,
            SuMethodSummaryKind.ROOT_CONTEXT to SuCopyKey.METHOD_SUMMARY_ROOT_CONTEXT,
            SuMethodSummaryKind.FALLBACK_ABNORMAL to SuCopyKey.METHOD_SUMMARY_FALLBACK_ABNORMAL,
            SuMethodSummaryKind.FALLBACK_CONTEXT to SuCopyKey.METHOD_SUMMARY_FALLBACK_CONTEXT,
            SuMethodSummaryKind.UNAVAILABLE to SuCopyKey.METHOD_SUMMARY_UNAVAILABLE,
            SuMethodSummaryKind.NORMAL to SuCopyKey.METHOD_SUMMARY_NORMAL,
            SuMethodSummaryKind.LOADED to SuCopyKey.METHOD_SUMMARY_LOADED,
        )
        val results = visible.map { (kind, _) -> suMethod(summaryKind = kind, summary = "ignored-${kind.name}") } +
            suMethod(summaryKind = SuMethodSummaryKind.DAEMON_NAMES, summary = "magiskd/kernelsu") +
            suMethod(summaryKind = SuMethodSummaryKind.UNKNOWN, summary = "custom raw summary")
        val rows = suCopy(methods = results).methodRows

        visible.forEachIndexed { index, (_, key) ->
            assertEquals(UiText.Message(key), rows[index].value)
        }
        assertEquals(UiText.Literal("magiskd/kernelsu"), rows[visible.size].value)
        assertEquals(UiText.Literal("custom raw summary"), rows[visible.size + 1].value)
    }

    @Test
    fun `ready method statuses map typed outcomes to visual status`() {
        val results = listOf(
            SuMethodOutcome.CLEAN to DetectorStatus.allClear(),
            SuMethodOutcome.DETECTED to DetectorStatus.danger(),
            SuMethodOutcome.SUPPORT to DetectorStatus.info(InfoKind.SUPPORT),
        ).map { (outcome, _) -> suMethod(kind = SuMethodKind.FILE_SCAN, summaryKind = SuMethodSummaryKind.CLEAN, outcome = outcome) }
        val rows = suCopy(methods = results).methodRows

        assertEquals(
            listOf(
                DetectorStatus.allClear(),
                DetectorStatus.danger(),
                DetectorStatus.info(InfoKind.SUPPORT),
            ),
            rows.map { it.status },
        )
        rows.forEach { assertTrue(it.detailMonospace) }
    }

    @Test
    fun `raw line detail keeps paths and contexts verbatim`() {
        val lines = listOf("/system/bin/su", "/system/xbin/su (mode 0755)", "/data/adb/magisk/magiskd")
        val rows = suCopy(
            methods = listOf(
                suMethod(
                    kind = SuMethodKind.FILE_SCAN,
                    summaryKind = SuMethodSummaryKind.SU_FOUND,
                    detail = lines.joinToString(", "),
                    detailFacts = SuMethodDetail.RawLines(lines),
                ),
                suMethod(
                    kind = SuMethodKind.DAEMON_SCAN,
                    detail = "fallback raw line",
                    detailFacts = SuMethodDetail.RawLines(emptyList()),
                ),
                suMethod(
                    kind = SuMethodKind.DAEMON_SCAN,
                    summaryKind = SuMethodSummaryKind.DAEMON_NAMES,
                    detailFacts = SuMethodDetail.RawLines(lines),
                ),
                suMethod(kind = SuMethodKind.FILE_SCAN, detail = "", detailFacts = SuMethodDetail.RawLines(emptyList())),
            ),
        ).methodRows

        assertEquals(UiText.Literal(lines.joinToString(", ")), rows[0].detail)
        assertEquals(UiText.Literal("fallback raw line"), rows[1].detail)
        assertEquals(UiText.Literal(lines.joinToString(", ")), rows[2].detail)
        assertEquals(UiText.Literal(""), rows[3].detail)
    }

    @Test
    fun `plain and missing details stay raw literal or absent`() {
        val rows = suCopy(
            methods = listOf(
                suMethod(kind = SuMethodKind.NATIVE_LIBRARY, detail = "libsu_jni.so sha256=abc123"),
                suMethod(kind = SuMethodKind.NATIVE_LIBRARY, detail = null),
                suMethod(kind = SuMethodKind.NATIVE_SYSCALL, detail = "raw technical detail"),
            ),
        ).methodRows

        assertEquals(UiText.Literal("libsu_jni.so sha256=abc123"), rows[0].detail)
        assertNull(rows[1].detail)
        assertEquals(UiText.Literal("raw technical detail"), rows[2].detail)
    }

    @Test
    fun `unobserved path detail is pluralized by total paths with typed count arguments`() {
        val result = SuMethodResult(
            label = "fileScan",
            summary = "Partial",
            outcome = SuMethodOutcome.SUPPORT,
            kind = SuMethodKind.FILE_SCAN,
            summaryKind = SuMethodSummaryKind.PARTIAL,
            detailFacts = SuMethodDetail.UnobservedPaths(unobservableCount = 1, totalCount = 5),
        )
        val detail = suCopy(methods = listOf(result)).methodRows.single().detail as UiText.Plural

        assertEquals(SuCopyKey.METHOD_DETAIL_UNOBSERVED_PATHS, detail.key)
        assertEquals(5L, detail.count)
        assertEquals(listOf(TextArg.Count(1), TextArg.Count(5)), detail.args)
    }

    @Test
    fun `native detail combines self checks and process residue by typed facts`() {
        val self = "u:r:untrusted_app:s0:c10,c256"
        val processes = listOf("pid=9 context=u:r:magisk:s0", "pid=10 context=u:r:su:s0")
        val processesText = processes.joinToString("\n")

        fun detail(facts: SuMethodDetail.Native, raw: String? = null) = suCopy(
            methods = listOf(suMethod(kind = SuMethodKind.NATIVE_SYSCALL, detail = raw, detailFacts = facts)),
        ).methodRows.single().detail

        val all = SuMethodDetail.Native(
            selfContext = self,
            nativeAvailable = true,
            checkedProcessCount = 180,
            deniedProcessCount = 9,
            suspiciousProcesses = processes,
        )
        assertEquals(
            UiText.Message(
                SuCopyKey.METHOD_DETAIL_SELF_CHECKS_AND_PROCESSES,
                listOf(TextArg.Literal(self), TextArg.Count(180), TextArg.Count(9), TextArg.Literal(processesText)),
            ),
            detail(all),
        )
        assertEquals(
            UiText.Message(
                SuCopyKey.METHOD_DETAIL_SELF_AND_CHECKS,
                listOf(TextArg.Literal(self), TextArg.Count(180), TextArg.Count(9)),
            ),
            detail(all.copy(suspiciousProcesses = emptyList())),
        )
        assertEquals(
            UiText.Message(
                SuCopyKey.METHOD_DETAIL_SELF_WITH_PROCESSES,
                listOf(TextArg.Literal(self), TextArg.Literal(processesText)),
            ),
            detail(all.copy(nativeAvailable = false)),
        )
        assertEquals(
            UiText.Message(SuCopyKey.METHOD_DETAIL_SELF, listOf(TextArg.Literal(self))),
            detail(all.copy(nativeAvailable = false, suspiciousProcesses = emptyList())),
        )
    }

    @Test
    fun `native detail without self keeps checks separate from raw process lines`() {
        val processes = listOf("pid=9 context=u:r:magisk:s0", "pid=10 context=u:r:su:s0")
        val processesText = processes.joinToString("\n")

        fun detail(facts: SuMethodDetail.Native, raw: String? = null) = suCopy(
            methods = listOf(suMethod(kind = SuMethodKind.NATIVE_SYSCALL, detail = raw, detailFacts = facts)),
        ).methodRows.single().detail

        val all = SuMethodDetail.Native(
            selfContext = null,
            nativeAvailable = true,
            checkedProcessCount = 180,
            deniedProcessCount = 9,
            suspiciousProcesses = processes,
        )
        assertEquals(
            UiText.Message(
                SuCopyKey.METHOD_DETAIL_CHECKS_WITH_PROCESSES,
                listOf(TextArg.Count(180), TextArg.Count(9), TextArg.Literal(processesText)),
            ),
            detail(all),
        )
        assertEquals(
            UiText.Message(
                SuCopyKey.METHOD_DETAIL_CHECKS,
                listOf(TextArg.Count(180), TextArg.Count(9)),
            ),
            detail(all.copy(suspiciousProcesses = emptyList())),
        )
        assertEquals(UiText.Literal(processesText), detail(all.copy(nativeAvailable = false)))
        assertEquals(UiText.Literal("raw detail only"), detail(all.copy(nativeAvailable = false, suspiciousProcesses = emptyList()), raw = "raw detail only"))
        assertNull(detail(all.copy(nativeAvailable = false, suspiciousProcesses = emptyList()), raw = null))
    }

    @Test
    fun `blank native self context and blank process lines are treated as absent`() {
        val rows = suCopy(
            methods = listOf(
                suMethod(
                    kind = SuMethodKind.NATIVE_SYSCALL,
                    detail = "raw fallback",
                    detailFacts = SuMethodDetail.Native(
                        selfContext = "   ",
                        nativeAvailable = false,
                        suspiciousProcesses = listOf("", " "),
                    ),
                ),
                suMethod(
                    kind = SuMethodKind.NATIVE_SYSCALL,
                    detailFacts = SuMethodDetail.Native(
                        selfContext = "u:r:untrusted_app:s0",
                        nativeAvailable = true,
                        checkedProcessCount = 0,
                        deniedProcessCount = 0,
                        suspiciousProcesses = listOf(""),
                    ),
                ),
            ),
        ).methodRows

        assertEquals(UiText.Literal("raw fallback"), rows[0].detail)
        assertEquals(
            UiText.Message(
                SuCopyKey.METHOD_DETAIL_SELF_AND_CHECKS,
                listOf(TextArg.Literal("u:r:untrusted_app:s0"), TextArg.Count(0), TextArg.Count(0)),
            ),
            rows[1].detail,
        )
    }

    @Test
    fun `raw method fields that resemble copy keys remain literal`() {
        val raw = "METHOD_LABEL_FILE_SCAN /system/bin/su"
        val rows = suCopy(
            methods = listOf(
                suMethod(
                    kind = SuMethodKind.UNKNOWN,
                    summaryKind = SuMethodSummaryKind.UNKNOWN,
                    label = raw,
                    summary = "Clean",
                    detail = raw,
                ),
            ),
        ).methodRows

        assertEquals(UiText.Literal(raw), rows.single().label)
        assertEquals(UiText.Literal("Clean"), rows.single().value)
        assertEquals(UiText.Literal(raw), rows.single().detail)
    }
}
