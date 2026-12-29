package com.eltavine.duckdetector.features.su.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.su.domain.SuStage
import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SuCardCopyScanTest {

    private val scanKeys = listOf(
        SuCopyKey.SCAN_SU_PATHS_CHECKED,
        SuCopyKey.SCAN_DAEMON_PATHS_CHECKED,
        SuCopyKey.SCAN_PROC_CONTEXTS_CHECKED,
        SuCopyKey.SCAN_PROC_READS_DENIED,
    )

    @Test
    fun `loading scan rows are all pending support`() {
        val rows = suCopy(stage = SuStage.LOADING).scanRows

        assertEquals(scanKeys, rows.map { copyKeyOf(it.label) })
        rows.forEach { row ->
            assertEquals(UiText.Message(SuCopyKey.VALUE_PENDING), row.value)
            assertEquals(DetectorStatus.info(InfoKind.SUPPORT), row.status)
            assertNull(row.detail)
        }
    }

    @Test
    fun `failed scan rows report errors for path probes and not available for process probes`() {
        val rows = suCopy(stage = SuStage.FAILED, errorMessage = "ignored").scanRows

        assertEquals(scanKeys, rows.map { copyKeyOf(it.label) })
        assertEquals(UiText.Message(SuCopyKey.VALUE_ERROR), rows[0].value)
        assertEquals(UiText.Message(SuCopyKey.VALUE_ERROR), rows[1].value)
        assertEquals(UiText.Message(SuCopyKey.VALUE_NOT_AVAILABLE), rows[2].value)
        assertEquals(UiText.Message(SuCopyKey.VALUE_NOT_AVAILABLE), rows[3].value)
        assertEquals(DetectorStatus.info(InfoKind.ERROR), rows[0].status)
        assertEquals(DetectorStatus.info(InfoKind.ERROR), rows[1].status)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), rows[2].status)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), rows[3].status)
    }

    @Test
    fun `ready native scan rows expose exact numeric counters`() {
        val rows = suCopy(
            stage = SuStage.READY,
            checkedSuPathCount = 9,
            checkedDaemonPathCount = 4,
            checkedProcessCount = 250,
            deniedProcessCount = 11,
            unobservablePathCount = 3,
        ).scanRows

        assertEquals(scanKeys, rows.map { copyKeyOf(it.label) })
        assertEquals(
            listOf(
                UiText.Literal("9"),
                UiText.Literal("4"),
                UiText.Literal("250"),
                UiText.Literal("11"),
            ),
            rows.map { it.value },
        )
        assertEquals(
            listOf(
                DetectorStatus.info(InfoKind.SUPPORT),
                DetectorStatus.info(InfoKind.SUPPORT),
                DetectorStatus.allClear(),
                DetectorStatus.info(InfoKind.SUPPORT),
            ),
            rows.map { it.status },
        )
        rows.forEach { assertNull(it.detail) }
    }

    @Test
    fun `ready native process rows with zero checked contexts remain support status`() {
        val rows = suCopy(
            checkedProcessCount = 0,
            deniedProcessCount = 18,
        ).scanRows

        assertEquals(UiText.Literal("0"), rows[2].value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), rows[2].status)
        assertEquals(UiText.Literal("18"), rows[3].value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), rows[3].status)
    }

    @Test
    fun `ready fallback scan rows mark process counters not available while keeping path counts`() {
        val rows = suCopy(
            nativeAvailable = false,
            checkedSuPathCount = 9,
            checkedDaemonPathCount = 4,
            checkedProcessCount = 250,
            deniedProcessCount = 11,
        ).scanRows

        assertEquals(UiText.Literal("9"), rows[0].value)
        assertEquals(UiText.Literal("4"), rows[1].value)
        assertEquals(UiText.Message(SuCopyKey.VALUE_NOT_AVAILABLE), rows[2].value)
        assertEquals(UiText.Message(SuCopyKey.VALUE_NOT_AVAILABLE), rows[3].value)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), rows[2].status)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), rows[3].status)
    }

    @Test
    fun `scan labels are keyed messages even when error message is raw`() {
        val rows = suCopy(stage = SuStage.FAILED, errorMessage = "SCAN_SU_PATHS_CHECKED").scanRows

        rows.forEach { row ->
            assertTrue(row.label is UiText.Message)
            assertNull(row.detail)
        }
    }
}
