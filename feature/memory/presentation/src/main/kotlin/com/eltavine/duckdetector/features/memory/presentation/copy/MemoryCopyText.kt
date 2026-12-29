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

package com.eltavine.duckdetector.features.memory.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryMethod
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodOutcome
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryRowIcon

internal fun copyText(key: MemoryCopyKey, vararg args: TextArg): UiText =
    UiText.Message(key, args.toList())

internal fun copyPlural(key: MemoryCopyKey, amount: Int, vararg args: TextArg): UiText =
    UiText.Plural(key, amount.toLong(), args.toList())

internal fun countArg(value: Int): TextArg = TextArg.Count(value.toLong())

internal fun countText(value: Int): UiText = copyText(MemoryCopyKey.VALUE_COUNT, countArg(value))

internal fun literalText(value: String): UiText = UiText.Literal(value)

internal fun MemoryFindingSeverity.status(): DetectorStatus = when (this) {
    MemoryFindingSeverity.CRITICAL,
    MemoryFindingSeverity.HIGH -> DetectorStatus.danger()

    MemoryFindingSeverity.MEDIUM -> DetectorStatus.warning()
    MemoryFindingSeverity.LOW -> DetectorStatus.info(InfoKind.SUPPORT)
}

internal fun MemoryMethodOutcome.status(): DetectorStatus = when (this) {
    MemoryMethodOutcome.CLEAN -> DetectorStatus.allClear()
    MemoryMethodOutcome.REVIEW -> DetectorStatus.warning()
    MemoryMethodOutcome.DETECTED -> DetectorStatus.danger()
    MemoryMethodOutcome.SUPPORT -> DetectorStatus.info(InfoKind.SUPPORT)
}

internal fun MemoryMethod.rowIcon(): MemoryRowIcon? = when (this) {
    MemoryMethod.SIGNAL_HANDLERS -> MemoryRowIcon.SIGNAL_HANDLER
    MemoryMethod.ELF_TEXT_CRC -> MemoryRowIcon.CODE_INTEGRITY
    MemoryMethod.CROSS_SEGMENT_JUMPS -> MemoryRowIcon.TRAMPOLINE_JUMP
    else -> null
}
