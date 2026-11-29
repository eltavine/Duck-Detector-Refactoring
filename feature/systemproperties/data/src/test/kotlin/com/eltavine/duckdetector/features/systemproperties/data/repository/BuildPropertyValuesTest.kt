/*
 * Copyright 2026 Duck Apps Contributor
 * SPDX-License-Identifier: Apache-2.0
 */

package com.eltavine.duckdetector.features.systemproperties.data.repository

import com.eltavine.duckdetector.features.systemproperties.data.rules.buildPropertyRules
import com.eltavine.duckdetector.features.systemproperties.data.rules.expectedValue
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BuildPropertyValuesTest {
    private val catalog = buildPropertyRules(sdkInt = 37, is64Bit = true)

    @Test
    fun `catalog covers device build version ABI flags and all five attestation fields`() {
        val fields = catalog.map { it.field }.toSet()
        assertEquals(catalog.size, fields.size)
        assertTrue(fields.containsAll(listOf("Build.MODEL", "Build.BRAND", "Build.PRODUCT", "Build.DEVICE",
            "Build.BOARD", "Build.MANUFACTURER", "Build.FINGERPRINT", "Build.ID", "Build.DISPLAY", "Build.TIME",
            "Build.SOC_MODEL", "Build.SOC_MANUFACTURER", "Build.SUPPORTED_ABIS", "Build.IS_DEBUGGABLE",
            "Build.VERSION.SDK_INT", "Build.VERSION.SDK_INT_FULL", "Build.VERSION.SECURITY_PATCH",
            "Build.VERSION.INCREMENTAL", "Build.VERSION.RELEASE", "Build.VERSION.MEDIA_PERFORMANCE_CLASS",
            "Build.VERSION.FIRST_SDK_INT", "Build.VERSION.DEVICE_INITIAL_SDK_INT")))
        assertEquals(5, fields.count { it.endsWith("_FOR_ATTESTATION") })
        // SERIAL is a permission-filtered placeholder and RADIO can legitimately change after Build init
        assertFalse("Build.SERIAL" in fields)
        assertFalse("Build.RADIO" in fields)
    }

    @Test
    fun `empty string defaults follow the specific framework field`() {
        assertEquals("unknown", expected("Build.MODEL", ""))
        assertEquals("", expected("Build.VERSION.SECURITY_PATCH", ""))
        assertEquals("", expected("Build.VERSION.BASE_OS", ""))
        assertEquals("REL", expected("Build.VERSION.PREVIEW_SDK_FINGERPRINT", ""))
        assertEquals("unsupported", expected("Build.STRONGBOX_MODEL", ""))
        assertEquals(" Model ", expected("Build.MODEL", " Model "))
    }

    @Test
    fun `system property integers follow libbase parsing rather than Java parsing`() {
        for (value in listOf("37", "+37", "037", " 0x25", "0X25")) {
            assertEquals(value, "37", expected("Build.VERSION.SDK_INT", value))
        }
        for (value in listOf("", "37 ", "-0x25", "0xFFFFFFFF", "2147483648", "text")) {
            assertEquals(value, "0", expected("Build.VERSION.SDK_INT", value))
        }
        assertEquals("1", expected("Build.HW_TIMEOUT_MULTIPLIER", "invalid"))
        assertEquals("0", expected("Build.VERSION.MEDIA_PERFORMANCE_CLASS", "0x25"))
        assertEquals("37", expected("Build.VERSION.MEDIA_PERFORMANCE_CLASS", "37"))
    }

    @Test
    fun `build time converts seconds to milliseconds and preserves framework parse failure default`() {
        assertEquals("1795996800000", expected("Build.TIME", "1795996800"))
        assertEquals("-1000", expected("Build.TIME", ""))
        assertEquals("-1000", expected("Build.TIME", "1 "))
    }

    @Test
    fun `boolean and build type flags use their actual property rules`() {
        assertEquals("true", expected("Build.IS_DEBUGGABLE", "0x1"))
        assertEquals("false", expected("Build.IS_DEBUGGABLE", "true"))
        assertEquals("true", expected("Build.IS_TREBLE_ENABLED", "yes"))
        assertEquals("false", expected("Build.IS_TREBLE_ENABLED", "TRUE"))
        assertEquals("true", expected("Build.IS_USERDEBUG", "userdebug"))
        assertEquals("false", expected("Build.IS_USER", "userdebug"))
        assertEquals("true", expected("Build.IS_EMULATOR", "1"))
        assertEquals("false", expected("Build.IS_EMULATOR", "01"))
    }

    @Test
    fun `ABI arrays and legacy fields follow the process bitness`() {
        assertEquals("arm64-v8a,armeabi-v7a", expected("Build.SUPPORTED_ABIS", "arm64-v8a,armeabi-v7a,"))
        assertEquals("", expected("Build.SUPPORTED_32_BIT_ABIS", ""))
        assertEquals("arm64-v8a", expected("Build.CPU_ABI", "arm64-v8a"))
        assertEquals("", expected("Build.CPU_ABI2", "arm64-v8a"))
        for (is64Bit in listOf(false, true)) {
            val rule = buildPropertyRules(37, is64Bit).single { it.field == "Build.CPU_ABI" }
            assertEquals(if (is64Bit) "ro.product.cpu.abilist64" else "ro.product.cpu.abilist32", rule.property)
        }
        assertEquals("ro.kernel.qemu", buildPropertyRules(30, true).single { it.field == "Build.IS_EMULATOR" }.property)
        assertEquals("ro.boot.qemu", buildPropertyRules(31, true).single { it.field == "Build.IS_EMULATOR" }.property)
    }

    @Test
    fun `full SDK and resource SDK use major minor and active codename rules`() {
        assertEquals("3600001", expected("Build.VERSION.SDK_INT_FULL", "36.1"))
        assertEquals("3600000", expected("Build.VERSION.SDK_INT_FULL", "36"))
        assertNull(expected("Build.VERSION.SDK_INT_FULL", "36.100000"))
        assertNull(expected("Build.VERSION.SDK_INT_FULL", ""))
        assertEquals("", expected("Build.VERSION.ACTIVE_CODENAMES", "REL"))
        assertEquals("A,B", expected("Build.VERSION.KNOWN_CODENAMES", "B,A,B"))
        assertEquals("38", expected("Build.VERSION.RESOURCES_SDK_INT", "37",
            mapOf("ro.build.version.all_codenames" to "CinnamonBun")))
        assertEquals("3700001", expected("Build.VERSION.RESOURCES_SDK_INT_FULL", "36.1",
            mapOf("ro.build.version.all_codenames" to "CinnamonBun")))
    }

    @Test
    fun `empty fingerprint is derived from property components and missing components stay unavailable`() {
        val parts = mapOf("ro.product.brand" to "Brand", "ro.product.name" to "Product",
            "ro.product.device" to "Device", "ro.build.version.release" to "17", "ro.build.id" to "ID",
            "ro.build.version.incremental" to "123", "ro.build.type" to "user", "ro.build.tags" to "release-keys")
        assertEquals("Brand/Product/Device:17/ID/123:user/release-keys", expected("Build.FINGERPRINT", "", parts))
        assertEquals("Explicit fingerprint", expected("Build.FINGERPRINT", "Explicit fingerprint"))
        assertNull(expected("Build.FINGERPRINT", "", parts - "ro.product.device"))
    }

    private fun expected(field: String, value: String, otherProperties: Map<String, String> = emptyMap()): String? {
        val rule = catalog.single { it.field == field }
        return rule.expectedValue { if (it == rule.property) value else otherProperties[it] }
    }
}
