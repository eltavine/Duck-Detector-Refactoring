/*
 * Copyright 2026 Duck Apps Contributor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.eltavine.duckdetector.features.tee.ui.copy

import androidx.compose.runtime.Composable
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey
import com.eltavine.duckdetector.features.tee.presentation.copy.TeeUiCopyKey

/** Resolves a typed TEE message directly for surfaces that need a plain String parameter. */
@Composable
internal fun resolveTeeCopy(key: TeeCopyKey, vararg args: TextArg): String =
    UiText.Message(TeeUiCopyKey(key), args.toList()).resolve()
