/*
 * Copyright 2026 Duck Apps Contributor
 * SPDX-License-Identifier: Apache-2.0
 */

package com.eltavine.duckdetector.capability.systemproperties.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class BuildFieldReaderTest {
    @Test
    fun `field rendering preserves scalar values ABI order and codename set semantics`() {
        assertEquals(" Model ", buildFieldText(" Model "))
        assertEquals("37", buildFieldText(37))
        assertEquals("1795996800000", buildFieldText(1795996800000L))
        assertEquals("true", buildFieldText(true))
        assertEquals("arm64-v8a,armeabi-v7a", buildFieldText(arrayOf("arm64-v8a", "armeabi-v7a")))
        assertEquals("A,B", buildFieldText(linkedSetOf("B", "A")))
        assertEquals("", buildFieldText(emptyArray<String>()))
        assertNull(buildFieldText(null))
    }
}
