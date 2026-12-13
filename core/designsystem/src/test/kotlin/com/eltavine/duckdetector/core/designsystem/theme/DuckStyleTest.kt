package com.eltavine.duckdetector.core.designsystem.theme

import org.junit.Assert.assertEquals
import org.junit.Test

class DuckStyleTest {
    @Test
    fun glassIsDefaultOnlyWhereSupported() {
        for (sdk in listOf(29, 30, 31, 32, 33, 36)) {
            val expected = if (sdk < 31) DuckStyle.Material else DuckStyle.Glasmio
            for (value in listOf(null, "unknown", "glasmio")) {
                assertEquals(expected, DuckStyle.resolve(value, sdk))
            }
            assertEquals(sdk >= 31, DuckStyle.Glasmio in DuckStyle.available(sdk))
        }
    }

    @Test
    fun existingPreferencesAndAllSupportedChoicesRoundTrip() {
        for (sdk in listOf(29, 31, 36)) {
            assertEquals(DuckStyle.Miuix, DuckStyle.resolve("miuix", sdk))
            assertEquals(DuckStyle.Material, DuckStyle.resolve("material", sdk))
            DuckStyle.available(sdk).forEach { assertEquals(it, DuckStyle.resolve(it.value, sdk)) }
        }
    }
}
