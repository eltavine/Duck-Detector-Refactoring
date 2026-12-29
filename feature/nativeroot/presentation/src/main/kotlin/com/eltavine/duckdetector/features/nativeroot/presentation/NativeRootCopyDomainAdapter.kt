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

package com.eltavine.duckdetector.features.nativeroot.presentation

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.core.copy.TextArg as CopyArg
import com.eltavine.duckdetector.core.copy.UiText as CopyUiText
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootNativeCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootTextKey
import com.eltavine.duckdetector.features.nativeroot.domain.TextArg as DomainArg
import com.eltavine.duckdetector.features.nativeroot.domain.UiText as DomainUiText
import com.eltavine.duckdetector.features.nativeroot.presentation.copy.NativeRootCopyKey
import com.eltavine.duckdetector.features.nativeroot.presentation.copy.NativeRootNativeCopyKey

internal fun CopyKey.toDomainId(): NativeRootTextKey = when (this) {
    is NativeRootCopyKey -> NativeRootCopyId.valueOf(name)
    is NativeRootNativeCopyKey -> NativeRootNativeCopyId.valueOf(name)
    else -> error("Copy key is not owned by NativeRoot")
}

internal fun CopyUiText.toDomainText(): DomainUiText = when (this) {
    is CopyUiText.Literal -> DomainCopyText.Literal(value)
    is CopyUiText.Message -> DomainCopyText.Message(key.toDomainId(), *args.map { it.toDomainArg() }.toTypedArray())
    is CopyUiText.Plural -> DomainCopyText.Plural(key.toDomainId(), count, *args.map { it.toDomainArg() }.toTypedArray())
}

internal fun CopyArg.toDomainArg(): DomainArg = when (this) {
    is CopyArg.Literal -> DomainCopyArg.Literal(value)
    is CopyArg.Count -> DomainCopyArg.Count(value)
    is CopyArg.Nested -> DomainCopyArg.Nested(text.toDomainText())
}
