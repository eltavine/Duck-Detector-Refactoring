/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.eltavine.duckdetector.features.tee.ui.card

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.tee.presentation.model.TeeHighlightSignalModel
import org.junit.Assert.assertEquals
import org.junit.Test

class FluentTeeSummaryNoteTest {
    private val path = TeeHighlightSignalModel(
        label = "Main certificate path",
        value = "Certificate 2 validity issue: CertificateExpiredException.",
        status = DetectorStatus.warning(),
    )
    private val full = "${path.label}: ${path.value}"

    @Test
    fun labeledOrValueOnlyCopyIsLeftToThePathBlock() {
        assertEquals("", fluentTeeSummaryNote(full, listOf(path)))
        assertEquals("", fluentTeeSummaryNote(path.value, listOf(path)))
        assertEquals("", fluentTeeSummaryNote(full, listOf(path.copy(value = path.value.removeSuffix(".")))))
    }

    @Test
    fun chinesePunctuationStillDeduplicatesOnlyOneWholeNote() {
        val chinese = path.copy(label = "主证书链", value = "证书已过期。")
        val copy = "主证书链：证书已过期。"
        val additional = "${copy}另有一项证据。"
        assertEquals("", fluentTeeSummaryNote(copy, listOf(chinese)))
        assertEquals("", fluentTeeSummaryNote("主证书链 : 证书已过期.", listOf(chinese)))
        assertEquals(additional, fluentTeeSummaryNote(additional, listOf(chinese)))
    }

    @Test
    fun sharedPrefixAndAdditionalEvidenceDoNotHideTheNote() {
        val additional = "$full Another finding was reported."
        val different = "${path.label}: a different finding."
        assertEquals(additional, fluentTeeSummaryNote(additional, listOf(path)))
        assertEquals(different, fluentTeeSummaryNote(different, listOf(path)))
    }

    @Test
    fun differentLabelsOnTheSameValueAreNotInterchangeable() {
        val other = path.copy(label = "Other certificate path")
        assertEquals(full, fluentTeeSummaryNote(full, listOf(other)))
        assertEquals("", fluentTeeSummaryNote(full, listOf(other, path)))
    }

    @Test
    fun noVisiblePathBlocksLeavesTheSummaryUnchanged() {
        assertEquals(full, fluentTeeSummaryNote(full, emptyList()))
    }

    @Test
    fun fluentPlacementKeepsExactlyTheSharedHighlights() {
        val boot = TeeHighlightSignalModel("Boot", "Matched", DetectorStatus.allClear())
        val crl = TeeHighlightSignalModel("CRL", "Built-in", DetectorStatus.allClear())
        assertEquals(emptyList<TeeHighlightSignalModel>() to listOf(boot), splitFluentTeeHighlights(listOf(boot)))
        assertEquals(listOf(path) to listOf(boot, crl), splitFluentTeeHighlights(listOf(boot, path, crl)))
        assertEquals(emptyList<TeeHighlightSignalModel>() to emptyList<TeeHighlightSignalModel>(), splitFluentTeeHighlights(emptyList()))
    }
}
