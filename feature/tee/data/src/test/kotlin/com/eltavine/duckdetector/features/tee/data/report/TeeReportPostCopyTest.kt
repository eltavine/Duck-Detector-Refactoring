/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.features.tee.data.verification.rkp.ManufacturerComparison
import com.eltavine.duckdetector.features.tee.data.verification.rkp.RkpProvisionedManufacturerAnomalyKind
import com.eltavine.duckdetector.features.tee.data.verification.rkp.RkpProvisionedManufacturerResult
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeReportPostCopyTest {

    @Test
    fun `every timing-skip signature reaches typed summary and row copies`() {
        val summaryKeys = TimingSideChannelSkipSignature.entries.map { skip ->
            ((timingSideChannelSkipSummaryCopy(skip)) as DomainCopyText.Message<TeeCopyKey>).key
        }.toSet()
        val rowKeys = TimingSideChannelSkipSignature.entries.map { skip ->
            ((timingSideChannelSkipRowCopy(skip)) as DomainCopyText.Message<TeeCopyKey>).key
        }.toSet()
        assertEquals(
            setOf(
                TeeIndicatorCopyKey.IND_TIMING_SKIP_KNOWN_MODULE_BODY,
                TeeIndicatorCopyKey.IND_TIMING_SKIP_PRIVATE_BINDER_BODY,
            ),
            summaryKeys,
        )
        assertEquals(
            setOf(
                TeeValueCopyKey.VAL_TIMING_SKIP_KNOWN_MODULE_ROW,
                TeeValueCopyKey.VAL_TIMING_SKIP_PRIVATE_BINDER_ROW,
            ),
            rowKeys,
        )
    }

    @Test
    fun `rkp unmatched sources keep raw source and manufacturer literals`() {
        val result = RkpProvisionedManufacturerResult(
            probeRan = true,
            anomalyKind = RkpProvisionedManufacturerAnomalyKind.MISMATCH,
            detail = "canonical",
            comparisons = listOf(
                ManufacturerComparison(
                    leftSource = "RKP map[3]",
                    leftValue = "Google",
                    rightSource = "ro.product.manufacturer",
                    rightValue = "Acme",
                    matches = false,
                )
            ),
            unavailableSources = listOf("Build.MANUFACTURER_FOR_ATTESTATION", "ATTESTATION_ID_MANUFACTURER"),
        )
        val text = rkpManufacturerDetailCopy(result) as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeValueCopyKey.VAL_LIST_SPACE_PAIR, text.key)
        val keys = flatten(text).map { it.key }
        assertTrue(TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_MISMATCHED_BODY in keys)
        assertTrue(TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_NOT_EVALUATED_BODY in keys)
        assertTrue(TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_MISMATCH_NOTE_BODY in keys)
        val mismatch = flatten(text).single {
            it.key == TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_MISMATCHED_BODY
        }
        assertEquals(
            listOf(
                DomainCopyArg.Literal("RKP map[3]"),
                DomainCopyArg.Literal("Google"),
                DomainCopyArg.Literal("ro.product.manufacturer"),
                DomainCopyArg.Literal("Acme"),
            ),
            mismatch.args,
        )
        val notEvaluated = flatten(text).single {
            it.key == TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_NOT_EVALUATED_BODY
        }
        assertEquals(
            listOf(
                DomainCopyArg.Literal("Build.MANUFACTURER_FOR_ATTESTATION, ATTESTATION_ID_MANUFACTURER")
            ),
            notEvaluated.args,
        )
    }

    @Test
    fun `rkp matched sources use matched sentence and clean probe omits notes`() {
        val result = RkpProvisionedManufacturerResult(
            probeRan = true,
            anomalyKind = RkpProvisionedManufacturerAnomalyKind.NONE,
            detail = "canonical",
            comparisons = listOf(
                ManufacturerComparison(
                    leftSource = "RKP map[3]",
                    leftValue = "Google",
                    rightSource = "Build.MANUFACTURER",
                    rightValue = "Google",
                    matches = true,
                )
            ),
        )
        val text = rkpManufacturerDetailCopy(result) as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_MATCHED_BODY, text.key)
        assertEquals(
            listOf(
                DomainCopyArg.Literal("RKP map[3]"),
                DomainCopyArg.Literal("Google"),
                DomainCopyArg.Literal("Build.MANUFACTURER"),
                DomainCopyArg.Literal("Google"),
            ),
            text.args,
        )
    }

    @Test
    fun `rkp unavailable probe with no sources keeps no-pair and not-evaluated sentences`() {
        val result = RkpProvisionedManufacturerResult(
            probeRan = true,
            anomalyKind = RkpProvisionedManufacturerAnomalyKind.UNAVAILABLE,
            detail = "canonical",
            unavailableSources = listOf("ro.product.manufacturer"),
        )
        val text = rkpManufacturerDetailCopy(result) as DomainCopyText.Message<TeeCopyKey>
        val keys = flatten(text).map { it.key }
        assertTrue(TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_NO_PAIR_BODY in keys)
        assertTrue(TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_NOT_EVALUATED_BODY in keys)
        assertTrue(TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_MISMATCH_NOTE_BODY !in keys)
    }

    private fun flatten(text: TeeText): List<DomainCopyText.Message<TeeCopyKey>> = buildList {
        if (text is DomainCopyText.Message<TeeCopyKey>) {
            add(text)
            text.args.forEach { arg ->
                if (arg is DomainCopyArg.Nested) addAll(flatten(arg.text as TeeText))
            }
        }
    }
}
