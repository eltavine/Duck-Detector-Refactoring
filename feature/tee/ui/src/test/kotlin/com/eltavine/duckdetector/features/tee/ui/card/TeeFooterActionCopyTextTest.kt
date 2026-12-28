/*
 * Copyright 2026 Duck Apps Contributor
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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCardCopyKey
import com.eltavine.duckdetector.features.tee.presentation.copy.TeeUiCopyKey
import com.eltavine.duckdetector.features.tee.presentation.model.TeeFooterActionCopy
import com.eltavine.duckdetector.features.tee.presentation.model.TeeFooterActionId
import com.eltavine.duckdetector.features.tee.presentation.model.TeeFooterActionModel
import org.junit.Assert.assertEquals
import org.junit.Test

class TeeFooterActionCopyTextTest {

    @Test
    fun `typed action label is rendered as supplied`() {
        val typed = UiText.Message(TeeUiCopyKey(TeeCardCopyKey.ACTION_CERTIFICATES))
        val action = TeeFooterActionModel(
            id = TeeFooterActionId.CERTIFICATES,
            label = "canonical fallback",
            counter = "3",
            copy = TeeFooterActionCopy(typed),
        )
        assertEquals(typed, action.visibleLabel())
    }

    @Test
    fun `legacy action with counter goes through typed wrapper without English format guesses`() {
        val action = TeeFooterActionModel(
            id = TeeFooterActionId.CERTIFICATES,
            label = "Certificates",
            counter = "3",
        )
        assertEquals(
            UiText.Message(
                TeeUiCopyKey(TeeCardCopyKey.ACTION_WITH_COUNTER),
                listOf(TextArg.Nested(UiText.Literal("Certificates")), TextArg.Literal("3")),
            ),
            action.visibleLabel(),
        )
    }

    @Test
    fun `legacy action without counter keeps canonical literal`() {
        val action = TeeFooterActionModel(TeeFooterActionId.DETAILS, "Details")
        assertEquals(UiText.Literal("Details"), action.visibleLabel())
    }
}
