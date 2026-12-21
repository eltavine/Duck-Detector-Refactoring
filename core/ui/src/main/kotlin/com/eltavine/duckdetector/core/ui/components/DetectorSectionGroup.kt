/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.eltavine.duckdetector.core.ui.components

import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveSectionGroup
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveSectionGroupScope

@DslMarker
public annotation class DetectorSectionGroupDsl

@DetectorSectionGroupDsl
public class DetectorSectionGroupScope internal constructor(
    private val delegate: AdaptiveSectionGroupScope,
) {
    public fun item(
        visible: Boolean = true,
        content: @Composable () -> Unit,
    ) {
        delegate.item(visible, content)
    }
}

/** Duck DSL facade; cross-skin segmented/grouped geometry lives in uihelper. */
@Composable
public fun DetectorSectionGroup(
    modifier: Modifier = Modifier,
    content: DetectorSectionGroupScope.() -> Unit,
) {
    AdaptiveSectionGroup(modifier = modifier) {
        DetectorSectionGroupScope(this).content()
    }
}
