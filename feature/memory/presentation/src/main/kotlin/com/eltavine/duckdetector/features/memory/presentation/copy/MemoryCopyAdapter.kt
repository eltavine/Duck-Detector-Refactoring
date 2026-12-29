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

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.core.copy.TextArg as CopyArg
import com.eltavine.duckdetector.core.copy.UiText as CopyUiText
import com.eltavine.duckdetector.features.memory.domain.MemoryNativeCopyId
import com.eltavine.duckdetector.features.memory.domain.MemoryTextKey
internal fun MemoryTextKey.toCopyKey(): CopyKey = when (this) {
    is MemoryNativeCopyId -> MemoryNativeCopyKey.valueOf(name)
}

internal fun DomainCopyText<*>.toCopyText(): CopyUiText = when (this) {
    is DomainCopyText.Literal -> CopyUiText.Literal(value)
    is DomainCopyText.Message -> {
        val typedKey = key as? MemoryTextKey ?: error("Memory copy uses a foreign key: $key")
        CopyUiText.Message(typedKey.toCopyKey(), args.map { it.toCopyArg() })
    }
    is DomainCopyText.Plural -> {
        val typedKey = key as? MemoryTextKey ?: error("Memory copy uses a foreign key: $key")
        CopyUiText.Plural(typedKey.toCopyKey(), count, args.map { it.toCopyArg() })
    }
    is DomainCopyText.Join -> error("Memory copy does not describe joined text")
}

internal fun DomainCopyArg<*>.toCopyArg(): CopyArg = when (this) {
    is DomainCopyArg.Literal -> CopyArg.Literal(value)
    is DomainCopyArg.Count -> CopyArg.Count(value)
    is DomainCopyArg.Nested -> CopyArg.Nested(text.toCopyText())
    is DomainCopyArg.Extra<*> -> error("Memory copy does not carry presentation extras")
}
