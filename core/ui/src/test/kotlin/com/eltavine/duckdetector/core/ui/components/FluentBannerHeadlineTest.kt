package com.eltavine.duckdetector.core.ui.components

import org.junit.Assert.assertEquals
import org.junit.Test

class FluentBannerHeadlineTest {
    @Test
    fun headerMustShowTheSameHeadlineInFull() {
        val verdict = "Policy-backed attestation anomalies were detected"
        assertEquals("", fluentBannerHeadline(verdict, verdict, headerVerdictFullyVisible = true))
        assertEquals(verdict, fluentBannerHeadline(verdict, verdict, headerVerdictFullyVisible = false))
        val fallback = "Local trust path"
        assertEquals(fallback, fluentBannerHeadline(fallback, "", headerVerdictFullyVisible = false))
        assertEquals(fallback, fluentBannerHeadline(fallback, verdict, headerVerdictFullyVisible = true))
    }
}
