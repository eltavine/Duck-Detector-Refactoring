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

package com.eltavine.duckdetector.features.memory.presentation.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg as CopyArg
import com.eltavine.duckdetector.core.copy.UiText as CopyUiText
import com.eltavine.duckdetector.features.memory.domain.MemoryNativeCopyId
import com.eltavine.duckdetector.features.memory.domain.MemoryTextKey
import com.eltavine.duckdetector.features.memory.domain.TextArg as DomainArg
import com.eltavine.duckdetector.features.memory.domain.UiText as DomainUiText

internal fun MemoryTextKey.toCopyKey(): CopyKey = when (this) {
    is MemoryNativeCopyId -> MemoryNativeCopyKey.valueOf(name)
}

internal fun DomainUiText.toCopyText(): CopyUiText = when (this) {
    is DomainUiText.Literal -> CopyUiText.Literal(value)
    is DomainUiText.Message -> CopyUiText.Message(key.toCopyKey(), args.map { it.toCopyArg() })
    is DomainUiText.Plural -> CopyUiText.Plural(key.toCopyKey(), count, args.map { it.toCopyArg() })
}

internal fun DomainArg.toCopyArg(): CopyArg = when (this) {
    is DomainArg.Literal -> CopyArg.Literal(value)
    is DomainArg.Count -> CopyArg.Count(value)
    is DomainArg.Nested -> CopyArg.Nested(text.toCopyText())
}
