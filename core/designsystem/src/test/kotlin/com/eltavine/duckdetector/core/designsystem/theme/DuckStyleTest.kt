package com.eltavine.duckdetector.core.designsystem.theme

import io.github.xiaotong6666.uihelper.mode.UiMode
import org.junit.Assert.assertEquals
import org.junit.Test

class DuckStyleTest {
    @Test
    fun glassIsDefaultOnlyWhereSupported() {
        for (sdk in listOf(29, 30, 31, 32, 33, 36)) {
            val expected = if (sdk < 31) UiMode.Material else UiMode.Glasmio
            for (value in listOf(null, "unknown", "glasmio")) {
                assertEquals(expected, resolveDuckStyle(value, sdk))
            }
            assertEquals(sdk >= 31, UiMode.Glasmio in availableDuckStyles(sdk))
        }
    }

    @Test
    fun existingPreferencesAndAllSupportedChoicesRoundTrip() {
        for (sdk in listOf(29, 31, 36)) {
            assertEquals(UiMode.Miuix, resolveDuckStyle("miuix", sdk))
            assertEquals(UiMode.Material, resolveDuckStyle("material", sdk))
            availableDuckStyles(sdk).forEach { assertEquals(it, resolveDuckStyle(it.value, sdk)) }
        }
    }
}
