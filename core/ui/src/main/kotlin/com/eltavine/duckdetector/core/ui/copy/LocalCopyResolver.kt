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

package com.eltavine.duckdetector.core.ui.copy

import androidx.compose.runtime.Composable
import androidx.compose.runtime.ProvidableCompositionLocal
import androidx.compose.runtime.staticCompositionLocalOf
import com.eltavine.duckdetector.core.copy.CopyResolver
import com.eltavine.duckdetector.core.copy.UiText

/**
 * The resolver supplied by the application composition root.
 *
 * Feature ui modules read this local while rendering their own descriptors. They never construct
 * a resolver from another feature's catalog or resolve copy in the presentation layer.
 */
public val LocalCopyResolver: ProvidableCompositionLocal<CopyResolver> =
    staticCompositionLocalOf { error("CopyResolver must be provided by the application composition root") }

/** Renders this descriptor with the resolver provided by the application composition root. */
@Composable
public fun UiText.resolve(): String = LocalCopyResolver.current.resolve(this)
