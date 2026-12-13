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

package com.eltavine.duckdetector.ui.appearance

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class GlassRecoveryTest {
    private val now = 100_000_000L
    private val crash = UiExit("app", now - 1000, true)
    private val earlier = crash.copy(timestamp = now - 2000)
    private val worker = crash.copy(process = "app:worker")

    @Test
    fun `only consecutive foreground segfaults in the main process trigger recovery`() {
        assertTrue(shouldRecoverGlass(listOf(worker, crash, worker, earlier), "app", 0, now))
        assertFalse(shouldRecoverGlass(listOf(worker, crash), "app", 0, now))
        assertFalse(shouldRecoverGlass(listOf(crash, earlier.copy(foregroundSegfault = false), earlier), "app", 0, now))
        assertFalse(shouldRecoverGlass(emptyList(), "app", 0, now))
    }

    @Test
    fun `a manual retry or stale history starts a fresh window`() {
        assertFalse(shouldRecoverGlass(listOf(crash, earlier), "app", earlier.timestamp, now))
        assertFalse(shouldRecoverGlass(listOf(crash, earlier.copy(timestamp = 1)), "app", 0, now))
        assertFalse(shouldRecoverGlass(listOf(crash, earlier), "app", 0, now - 1500))
    }
}
