package com.eltavine.duckdetector.features.su.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.su.domain.SuStage
import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey
import org.junit.Assert.assertEquals
import org.junit.Test

class SuCardCopyHeadlineTest {

    @Test
    fun `loading uses keyed title subtitle verdict and summary`() {
        val copy = suCopy(stage = SuStage.LOADING)

        assertEquals(UiText.Message(SuCopyKey.TITLE), copy.title)
        assertEquals(UiText.Message(SuCopyKey.SUBTITLE_LOADING), copy.subtitle)
        assertEquals(UiText.Message(SuCopyKey.VERDICT_LOADING), copy.verdict)
        assertEquals(UiText.Message(SuCopyKey.SUMMARY_LOADING), copy.summary)
    }

    @Test
    fun `failed keeps raw error message as literal and falls back when absent`() {
        val raw = "su probe failed: /data/local/tmp/bin ă schema-mismatch"

        val withError = suCopy(stage = SuStage.FAILED, errorMessage = raw)
        assertEquals(UiText.Message(SuCopyKey.TITLE), withError.title)
        assertEquals(UiText.Message(SuCopyKey.SUBTITLE_FAILED), withError.subtitle)
        assertEquals(UiText.Message(SuCopyKey.VERDICT_FAILED), withError.verdict)
        assertEquals(UiText.Literal(raw), withError.summary)

        val withoutError = suCopy(stage = SuStage.FAILED, errorMessage = "   ")
        assertEquals(UiText.Literal("   "), withoutError.summary)
        val nullError = suCopy(stage = SuStage.FAILED, errorMessage = null)
        assertEquals(UiText.Message(SuCopyKey.SUMMARY_FAILED), nullError.summary)
    }

    @Test
    fun `ready subtitle carries counts through typed arguments`() {
        val native = suCopy(checkedSuPathCount = 14, checkedDaemonPathCount = 9, nativeAvailable = true)
        assertEquals(
            UiText.Message(
                SuCopyKey.SUBTITLE_READY_NATIVE,
                listOf(TextArg.Count(14), TextArg.Count(9)),
            ),
            native.subtitle,
        )

        val fallback = suCopy(checkedSuPathCount = 0, checkedDaemonPathCount = 3, nativeAvailable = false)
        assertEquals(
            UiText.Message(
                SuCopyKey.SUBTITLE_READY_FALLBACK,
                listOf(TextArg.Count(0), TextArg.Count(3)),
            ),
            fallback.subtitle,
        )
        assertEquals(UiText.Message(SuCopyKey.TITLE), fallback.title)
    }

    @Test
    fun `verdict prioritizes daemons over every other indicator`() {
        val copy = suCopy(
            suBinaries = listOf("/system/xbin/su"),
            daemons = listOf(suDaemon("magiskd", "/data/adb/magisk/magiskd")),
            selfContextAbnormal = true,
            suspiciousProcesses = listOf("u:r:magisk:s0"),
            nativeAvailable = false,
        )

        assertEquals(
            UiText.Message(
                SuCopyKey.VERDICT_DAEMON_DETECTED,
                listOf(TextArg.Nested(UiText.Literal("magiskd"))),
            ),
            copy.verdict,
        )
    }

    @Test
    fun `verdict names up to two daemons and nests overflow count`() {
        val two = suCopy(daemons = listOf(suDaemon("magiskd"), suDaemon("kernelsu")))
        assertEquals(
            UiText.Message(
                SuCopyKey.VERDICT_DAEMON_DETECTED,
                listOf(TextArg.Nested(UiText.Literal("magiskd/kernelsu"))),
            ),
            two.verdict,
        )

        val overflowNames = UiText.Message(
            SuCopyKey.DAEMON_NAMES_OVERFLOW,
            listOf(TextArg.Literal("magiskd/kernelsu"), TextArg.Count(1)),
        )
        val fourDistinct = suCopy(
            daemons = listOf(
                suDaemon("magiskd"),
                suDaemon("kernelsu"),
                suDaemon("apatch"),
                suDaemon("apatch", "/data/adb/ap/other"),
            ),
        )
        assertEquals(
            UiText.Message(SuCopyKey.VERDICT_DAEMON_DETECTED, listOf(TextArg.Nested(overflowNames))),
            fourDistinct.verdict,
        )
    }

    @Test
    fun `verdict reports abnormal context before su binaries and limited clean state`() {
        assertEquals(
            UiText.Message(SuCopyKey.VERDICT_ABNORMAL_CONTEXT),
            suCopy(suBinaries = listOf("/system/bin/su"), selfContextAbnormal = true).verdict,
        )
        assertEquals(
            UiText.Message(SuCopyKey.VERDICT_ABNORMAL_CONTEXT),
            suCopy(suBinaries = listOf("/system/bin/su"), suspiciousProcesses = listOf("u:r:su:s0")).verdict,
        )
        assertEquals(
            UiText.Message(SuCopyKey.VERDICT_SU_BINARY_DETECTED),
            suCopy(suBinaries = listOf("/system/bin/su")).verdict,
        )
        assertEquals(
            UiText.Message(SuCopyKey.VERDICT_NO_INDICATORS_LIMITED),
            suCopy(nativeAvailable = false, selfContext = "").verdict,
        )
        assertEquals(
            UiText.Message(SuCopyKey.VERDICT_NO_INDICATORS),
            suCopy().verdict,
        )
    }

    @Test
    fun `summary mirrors daemon priority and passes rendered names`() {
        val one = suCopy(daemons = listOf(suDaemon("magiskd")), selfContextAbnormal = true)
        assertEquals(
            UiText.Message(
                SuCopyKey.SUMMARY_DAEMON_FOOTPRINTS,
                listOf(TextArg.Nested(UiText.Literal("magiskd"))),
            ),
            one.summary,
        )

        val overflow = UiText.Message(
            SuCopyKey.DAEMON_NAMES_OVERFLOW,
            listOf(TextArg.Literal("magiskd/kernelsu"), TextArg.Count(1)),
        )
        val three = suCopy(
            daemons = listOf(suDaemon("magiskd"), suDaemon("kernelsu"), suDaemon("apatch")),
            suBinaries = listOf("/system/bin/su"),
        )
        assertEquals(
            UiText.Message(SuCopyKey.SUMMARY_DAEMON_FOOTPRINTS, listOf(TextArg.Nested(overflow))),
            three.summary,
        )
    }

    @Test
    fun `summary distinguishes abnormal su limited and clean evidence`() {
        assertEquals(
            UiText.Message(SuCopyKey.SUMMARY_ABNORMAL_CONTEXT),
            suCopy(selfContextAbnormal = true, suBinaries = listOf("/system/bin/su")).summary,
        )
        assertEquals(
            UiText.Message(SuCopyKey.SUMMARY_ABNORMAL_CONTEXT),
            suCopy(suspiciousProcesses = listOf("u:r:magisk:s0")).summary,
        )
        assertEquals(
            UiText.Message(SuCopyKey.SUMMARY_SU_BINARIES),
            suCopy(suBinaries = listOf("/system/bin/su"), nativeAvailable = false).summary,
        )
        assertEquals(
            UiText.Message(SuCopyKey.SUMMARY_PROC_UNAVAILABLE),
            suCopy(nativeAvailable = false).summary,
        )
        assertEquals(UiText.Message(SuCopyKey.SUMMARY_CLEAN), suCopy().summary)
    }

    @Test
    fun `raw error never becomes a copy key`() {
        val raw = "SU_COPY_TITLE"
        val copy = suCopy(stage = SuStage.FAILED, errorMessage = raw)

        assertEquals(UiText.Literal(raw), copy.summary)
        assertEquals(UiText.Literal(raw), copy.impactItems.single().text)
        copy.artifactRows.forEach { assertEquals(UiText.Literal(raw), it.detail) }
        copy.contextRows.forEach { assertEquals(UiText.Literal(raw), it.detail) }
    }
}
