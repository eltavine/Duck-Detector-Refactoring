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

package com.eltavine.duckdetector.features.customrom.data.repository

import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class CustomRomBootloaderFindingTest {

    @Test
    fun `an explicitly unlocked value is a finding`() {
        listOf("0", " unlocked ", "FALSE").forEach { value ->
            val finding = bootloaderUnlockFinding(value)
            assertEquals(value, "Unlocked bootloader", finding?.summary)
            assertEquals(value, CustomRomModificationKind.BOOTLOADER, finding?.copy?.kind)
            assertNull(value, finding?.copy?.detail)
            assertEquals("Bootloader", finding?.category)
            assertEquals("ro.boot.flash.locked", finding?.signal)
            assertEquals("ro.boot.flash.locked=${value.trim()}", finding?.detail)
        }
    }

    @Test
    fun `a locked, empty, unreadable or unknown value is not`() {
        listOf("1", "locked", "true", "", "   ", null, "2").forEach { value ->
            assertNull("$value", bootloaderUnlockFinding(value))
        }
    }
}
