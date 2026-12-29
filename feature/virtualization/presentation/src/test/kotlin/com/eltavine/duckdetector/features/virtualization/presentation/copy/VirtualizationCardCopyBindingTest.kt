/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.eltavine.duckdetector.features.virtualization.presentation.copy

import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationMethodOutcome
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationReport
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalSeverity
import com.eltavine.duckdetector.features.virtualization.domain.countArg
import com.eltavine.duckdetector.features.virtualization.domain.rawArg
import com.eltavine.duckdetector.features.virtualization.presentation.VirtualizationCardModelMapper
import org.junit.Assert.assertEquals
import org.junit.Test

class VirtualizationCardCopyBindingTest {
    private val modelMapper = VirtualizationCardModelMapper()

    @Test
    fun `canonical model carries the typed copy for loading and failed reports`() {
        listOf(
            VirtualizationReport.loading(),
            VirtualizationReport.failed("/data/local/tmp/raw failure"),
            VirtualizationReport.failed("ignored").copy(errorMessage = null),
        ).forEach { report ->
            val model = modelMapper.map(report)

            assertEquals(VirtualizationCardCopyMapper.map(report), model.copy)
        }
    }

    @Test
    fun `canonical model carries the same typed copy for every ready branch`() {
        val reports = listOf(
            readyReport(),
            readyReport(coverage = false),
            readyReport(
                coverage = false,
                signals = listOf(
                    signal(
                        id = "danger",
                        label = "canonical label",
                        valueCopy = labelText(VirtualizationCopyId.VALUE_DANGER),
                        severity = VirtualizationSignalSeverity.DANGER,
                        detail = "/proc/self/maps raw",
                        detailCopy = copyMessage(
                            VirtualizationCopyId.SIGNAL_BUILD_STRONG_TOKEN_DETAIL,
                            rawArg("token"),
                            rawArg("ro.kernel.qemu"),
                            rawArg("1"),
                        ),
                        detailMonospace = true,
                    ),
                ),
                methods = listOf(
                    method(
                        label = "canonical method",
                        summary = "canonical summary",
                        outcome = VirtualizationMethodOutcome.WARNING,
                        detailCopy = copyMessage(VirtualizationCopyId.METHOD_GRAPHICS_DETAIL),
                    ),
                ),
                impacts = listOf(impact(copy = copyPlural(VirtualizationCopyId.VALUE_HIT_COUNT, 2, countArg(2)))),
            ),
            readyReport(
                signals = listOf(
                    signal(group = VirtualizationSignalGroup.HOST_APPS, severity = VirtualizationSignalSeverity.INFO),
                ),
            ).copy(hostAppCorroborationCount = 1),
        )

        reports.forEach { report ->
            val model = modelMapper.map(report)

            assertEquals(VirtualizationCardCopyMapper.map(report), model.copy)
        }
    }
}
