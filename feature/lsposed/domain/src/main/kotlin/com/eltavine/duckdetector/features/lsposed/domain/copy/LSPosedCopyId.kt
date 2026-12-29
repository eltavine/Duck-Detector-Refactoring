/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.eltavine.duckdetector.features.lsposed.domain.copy

import com.eltavine.duckdetector.core.copy.CopyKey

/**
 * Identity shared by the original card keys and the runtime diagnostic keys.
 *
 * Runtime copy is split into its own enum and resource files so neither catalog grows past the
 * repository's file-size limit; both families resolve through the same [LSPosedText] descriptors.
 */
interface LSPosedCopyId : CopyKey {
    val name: String

    val resourceName: String get() = "lsposed_copy_${name.lowercase()}"
}
