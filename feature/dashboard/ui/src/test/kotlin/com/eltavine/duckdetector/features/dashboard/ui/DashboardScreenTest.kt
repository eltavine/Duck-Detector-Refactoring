package com.eltavine.duckdetector.features.dashboard.ui

import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.core.report.ReportRow
import com.eltavine.duckdetector.core.ui.detector.AuditRowSeverity
import com.eltavine.duckdetector.core.ui.detector.SharedAuditReport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DashboardScreenTest {

    @Test
    fun `export filename sanitizes model and uses deterministic timestamp`() {
        assertEquals(
            "duck_detector_report_Pixel_7_20240102_030405.txt",
            generateExportReportFileName(" Pixel 7 ", 1704164645000L),
        )
    }

    @Test
    fun `blank model falls back to unknown`() {
        assertEquals(
            "duck_detector_report_unknown_20240102_030405.txt",
            generateExportReportFileName("   ", 1704164645000L),
        )
    }

    @Test
    fun `audit review presentation counts shared observations once and identifies affected card`() {
        assertNull(buildAuditReviewPresentation(listOf(null, null), emptyList()))
        val shared = SharedAuditReport(
            ReportBlock.Rows(
                "Shared runtime integrity observations",
                listOf(ReportRow("ART methods", "Review", "unexpected native modifier")),
            ),
            mapOf("ART methods" to AuditRowSeverity.REVIEW),
        )
        val sharedOnly = buildAuditReviewPresentation(listOf(shared, shared), emptyList())
        assertEquals(1, sharedOnly?.findingCount)
        assertTrue(sharedOnly?.detailLines?.single().orEmpty().startsWith("Shared runtime · "))

        val cardBlock = ReportBlock.Rows(
            "Card integrity observations",
            listOf(ReportRow("ART methods", "Review", "writable executable target")),
        )
        val modelOnly = buildAuditReviewPresentation(listOf(null, null), listOf("heap_residue" to cardBlock))
        assertEquals(1, modelOnly?.findingCount)
        assertTrue(modelOnly?.detailLines?.single().orEmpty().startsWith("heap_residue · "))
    }
}
