package com.eltavine.duckdetector.features.su.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.su.domain.SuStage
import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey
import com.eltavine.duckdetector.features.su.presentation.model.SuDetailRowCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SuCardCopyRowsTest {

    @Test
    fun `loading artifact and context rows are keyed pending placeholders`() {
        val copy = suCopy(stage = SuStage.LOADING)

        assertEquals(
            listOf(SuCopyKey.ROW_ROOT_DAEMONS, SuCopyKey.ROW_SU_BINARIES),
            copy.artifactRows.map { copyKeyOf(it.label) },
        )
        copy.artifactRows.forEach { row ->
            assertEquals(UiText.Message(SuCopyKey.VALUE_PENDING), row.value)
            assertEquals(DetectorStatus.info(InfoKind.SUPPORT), row.status)
            assertNull(row.detail)
            assertFalse(row.detailMonospace)
        }

        assertEquals(
            listOf(SuCopyKey.ROW_SELF_CONTEXT, SuCopyKey.ROW_SUSPICIOUS_PROCESSES, SuCopyKey.ROW_PROBE_PATH),
            copy.contextRows.map { copyKeyOf(it.label) },
        )
        assertEquals(
            listOf(
                UiText.Message(SuCopyKey.VALUE_PENDING),
                UiText.Message(SuCopyKey.VALUE_PENDING),
                UiText.Message(SuCopyKey.VALUE_LOADING),
            ),
            copy.contextRows.map { it.value },
        )
        copy.contextRows.forEach { row ->
            assertEquals(DetectorStatus.info(InfoKind.SUPPORT), row.status)
            assertNull(row.detail)
            assertFalse(row.detailMonospace)
        }
    }

    @Test
    fun `failed rows retain raw error as literal detail`() {
        val raw = "stat /system/xbin/su: EACCES (permission denied)"
        val copy = suCopy(stage = SuStage.FAILED, errorMessage = raw)

        assertEquals(
            listOf(UiText.Literal(raw), UiText.Literal(raw)),
            copy.artifactRows.map { it.detail },
        )
        assertEquals(
            listOf(UiText.Literal(raw), UiText.Literal(raw), UiText.Literal(raw)),
            copy.contextRows.map { it.detail },
        )
        assertEquals(UiText.Message(SuCopyKey.VALUE_ERROR), copy.artifactRows[0].value)
        assertEquals(UiText.Message(SuCopyKey.VALUE_ERROR), copy.artifactRows[1].value)
        assertEquals(UiText.Message(SuCopyKey.VALUE_ERROR), copy.contextRows[0].value)
        assertEquals(UiText.Message(SuCopyKey.VALUE_ERROR), copy.contextRows[1].value)
        assertEquals(UiText.Message(SuCopyKey.VALUE_UNAVAILABLE), copy.contextRows[2].value)
        (copy.artifactRows + copy.contextRows).forEach { row ->
            assertEquals(DetectorStatus.info(InfoKind.ERROR), row.status)
            assertFalse(row.detailMonospace)
        }
    }

    @Test
    fun `failed rows without message keep details absent`() {
        val copy = suCopy(stage = SuStage.FAILED, errorMessage = null)

        (copy.artifactRows + copy.contextRows).forEach { row ->
            assertNull(row.detail)
            assertEquals(DetectorStatus.info(InfoKind.ERROR), row.status)
        }
    }

    @Test
    fun `ready clean artifact rows report keyed none without raw detail`() {
        val copy = suCopy(suBinaries = emptyList(), daemons = emptyList())

        copy.artifactRows.forEach { row ->
            assertEquals(UiText.Message(SuCopyKey.VALUE_NONE), row.value)
            assertEquals(DetectorStatus.allClear(), row.status)
            assertNull(row.detail)
            assertTrue(row.detailMonospace)
        }
        assertEquals(
            listOf(SuCopyKey.ROW_ROOT_DAEMONS, SuCopyKey.ROW_SU_BINARIES),
            copy.artifactRows.map { copyKeyOf(it.label) },
        )
    }

    @Test
    fun `ready artifact rows show raw daemon paths and binary paths verbatim`() {
        val daemons = listOf(
            suDaemon("magiskd", "/data/adb/magisk/magiskd"),
            suDaemon("kernelsu", "/data/adb/modules/kernelsu/bin/ksud"),
        )
        val binaries = listOf("/system/bin/su", "/system/xbin/su", "/product/bin/su --raw")
        val copy = suCopy(suBinaries = binaries, daemons = daemons)

        val daemonRow = copy.artifactRows[0]
        assertEquals(UiText.Message(SuCopyKey.ROW_ROOT_DAEMONS), daemonRow.label)
        assertEquals(UiText.Literal("magiskd/kernelsu"), daemonRow.value)
        assertEquals(DetectorStatus.danger(), daemonRow.status)
        assertEquals(
            UiText.Literal("magiskd: /data/adb/magisk/magiskd\nkernelsu: /data/adb/modules/kernelsu/bin/ksud"),
            daemonRow.detail,
        )
        assertTrue(daemonRow.detailMonospace)

        val binaryRow = copy.artifactRows[1]
        assertEquals(UiText.Message(SuCopyKey.ROW_SU_BINARIES), binaryRow.label)
        assertEquals(UiText.Literal("3"), binaryRow.value)
        assertEquals(DetectorStatus.danger(), binaryRow.status)
        assertEquals(UiText.Literal(binaries.joinToString("\n")), binaryRow.detail)
        assertTrue(binaryRow.detailMonospace)
    }

    @Test
    fun `ready context rows cover normal abnormal and unknown self context`() {
        val normal = suCopy(selfContext = "u:r:untrusted_app:s0:c10,c256").contextRows[0]
        assertEquals(UiText.Message(SuCopyKey.ROW_SELF_CONTEXT), normal.label)
        assertEquals(UiText.Message(SuCopyKey.VALUE_NORMAL), normal.value)
        assertEquals(DetectorStatus.allClear(), normal.status)
        assertEquals(UiText.Literal("u:r:untrusted_app:s0:c10,c256"), normal.detail)
        assertTrue(normal.detailMonospace)

        val abnormal = suCopy(selfContext = "u:r:su:s0", selfContextAbnormal = true).contextRows[0]
        assertEquals(UiText.Message(SuCopyKey.VALUE_ABNORMAL), abnormal.value)
        assertEquals(DetectorStatus.danger(), abnormal.status)
        assertEquals(UiText.Literal("u:r:su:s0"), abnormal.detail)
        assertTrue(abnormal.detailMonospace)

        val unknown = suCopy(selfContext = "  ", selfContextAbnormal = false).contextRows[0]
        assertEquals(UiText.Message(SuCopyKey.VALUE_UNKNOWN), unknown.value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), unknown.status)
        assertEquals(UiText.Message(SuCopyKey.DETAIL_NO_SELF_CONTEXT), unknown.detail)
        assertFalse(unknown.detailMonospace)

        val abnormalBlank = suCopy(selfContext = "", selfContextAbnormal = true).contextRows[0]
        assertEquals(UiText.Message(SuCopyKey.VALUE_ABNORMAL), abnormalBlank.value)
        assertEquals(DetectorStatus.danger(), abnormalBlank.status)
        assertEquals(UiText.Message(SuCopyKey.DETAIL_NO_SELF_CONTEXT), abnormalBlank.detail)
    }

    @Test
    fun `suspicious process rows distinguish native clean fallback and raw process residue`() {
        val cleanNative = suCopy(nativeAvailable = true, suspiciousProcesses = emptyList()).contextRows[1]
        assertEquals(UiText.Message(SuCopyKey.ROW_SUSPICIOUS_PROCESSES), cleanNative.label)
        assertEquals(UiText.Message(SuCopyKey.VALUE_NONE), cleanNative.value)
        assertEquals(DetectorStatus.allClear(), cleanNative.status)
        assertEquals(UiText.Message(SuCopyKey.DETAIL_NO_SUSPICIOUS_PROCESSES), cleanNative.detail)
        assertTrue(cleanNative.detailMonospace)

        val cleanFallback = suCopy(nativeAvailable = false, selfContext = "u:r:untrusted_app:s0").contextRows[1]
        assertEquals(UiText.Message(SuCopyKey.VALUE_UNAVAILABLE), cleanFallback.value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), cleanFallback.status)
        assertEquals(UiText.Message(SuCopyKey.DETAIL_NATIVE_UNAVAILABLE), cleanFallback.detail)
        assertTrue(cleanFallback.detailMonospace)

        val residue = listOf("pid=4242 context=u:r:magisk:s0 comm=magiskd", "pid=5151 context=u:r:su:s0")
        val nativeResidue = suCopy(nativeAvailable = true, suspiciousProcesses = residue).contextRows[1]
        assertEquals(UiText.Literal("2"), nativeResidue.value)
        assertEquals(DetectorStatus.danger(), nativeResidue.status)
        assertEquals(UiText.Literal(residue.joinToString("\n")), nativeResidue.detail)
        assertTrue(nativeResidue.detailMonospace)

        val fallbackResidue = suCopy(nativeAvailable = false, suspiciousProcesses = residue).contextRows[1]
        assertEquals(UiText.Message(SuCopyKey.VALUE_UNAVAILABLE), fallbackResidue.value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), fallbackResidue.status)
        assertEquals(UiText.Literal(residue.joinToString("\n")), fallbackResidue.detail)
        assertTrue(fallbackResidue.detailMonospace)
    }

    @Test
    fun `probe path row selects typed scan mode and count arguments`() {
        val native = suCopy(nativeAvailable = true, checkedProcessCount = 128, deniedProcessCount = 7).contextRows[2]
        assertEquals(UiText.Message(SuCopyKey.ROW_PROBE_PATH), native.label)
        assertEquals(UiText.Message(SuCopyKey.VALUE_JNI_SYSCALL_SCAN), native.value)
        assertEquals(DetectorStatus.allClear(), native.status)
        assertEquals(
            UiText.Message(
                SuCopyKey.DETAIL_PROBE_NATIVE,
                listOf(TextArg.Count(128), TextArg.Count(7)),
            ),
            native.detail,
        )
        assertFalse(native.detailMonospace)

        val fallback = suCopy(
            nativeAvailable = false,
            selfContext = "u:r:untrusted_app:s0",
            checkedProcessCount = 128,
            deniedProcessCount = 7,
        ).contextRows[2]
        assertEquals(UiText.Message(SuCopyKey.VALUE_FALLBACK_SELF_READ), fallback.value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), fallback.status)
        assertEquals(UiText.Message(SuCopyKey.DETAIL_PROBE_FALLBACK), fallback.detail)

        val unavailable = suCopy(nativeAvailable = false, selfContext = "").contextRows[2]
        assertEquals(UiText.Message(SuCopyKey.VALUE_UNAVAILABLE), unavailable.value)
        assertEquals(DetectorStatus.info(InfoKind.ERROR), unavailable.status)
        assertEquals(UiText.Message(SuCopyKey.DETAIL_PROBE_FALLBACK), unavailable.detail)
    }

    @Test
    fun `row copy resolves every visible field to message literal or plural`() {
        val copy = suCopy(
            suBinaries = listOf("/system/bin/su"),
            daemons = listOf(suDaemon("magiskd")),
            suspiciousProcesses = listOf("u:r:magisk:s0"),
        )

        val rows: List<SuDetailRowCopy> = copy.artifactRows + copy.contextRows
        assertEquals(5, rows.size)
        rows.forEach { row ->
            assertTrue(row.label is UiText.Message)
            assertTrue(row.value is UiText.Message || row.value is UiText.Literal)
            if (row.detail != null) {
                assertTrue(row.detail is UiText.Message || row.detail is UiText.Literal)
                assertFalse(row.detail == UiText.Literal(""))
            }
        }
    }
}
