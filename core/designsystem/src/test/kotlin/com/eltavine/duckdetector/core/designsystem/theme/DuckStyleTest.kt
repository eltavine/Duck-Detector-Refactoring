package com.eltavine.duckdetector.core.designsystem.theme

import io.github.xiaotong6666.uihelper.mode.UiMode
import org.junit.Assert.assertEquals
import org.junit.Test

class DuckStyleTest {
    @Test
    fun glasmioIsDefaultWhereSupportedAndMaterialFallbackBelow31() {
        for (sdk in listOf(29, 30, 31, 32, 33, 36)) {
            val expectedDefault = if (sdk < 31) UiMode.Material else UiMode.Glasmio
            for (value in listOf(null, "", "unknown")) {
                assertEquals(expectedDefault, resolveDuckStyle(value, sdk))
            }
            assertEquals(sdk >= 31, UiMode.Glasmio in availableDuckStyles(sdk))
        }
    }

    @Test
    fun savedGlasmioFallsBackOnlyWhenUnsupported() {
        assertEquals(UiMode.Material, resolveDuckStyle("glasmio", 29))
        assertEquals(UiMode.Material, resolveDuckStyle("glasmio", 30))
        assertEquals(UiMode.Glasmio, resolveDuckStyle("glasmio", 31))
    }

    @Test
    fun existingPreferencesAndAllSupportedChoicesRoundTrip() {
        for (sdk in listOf(29, 30, 31, 36)) {
            assertEquals(UiMode.Miuix, resolveDuckStyle("miuix", sdk))
            assertEquals(UiMode.Material, resolveDuckStyle("material", sdk))
            assertEquals(UiMode.Fluent, resolveDuckStyle("fluent", sdk))
            availableDuckStyles(sdk).forEach { assertEquals(it, resolveDuckStyle(it.value, sdk)) }
        }
    }
}
