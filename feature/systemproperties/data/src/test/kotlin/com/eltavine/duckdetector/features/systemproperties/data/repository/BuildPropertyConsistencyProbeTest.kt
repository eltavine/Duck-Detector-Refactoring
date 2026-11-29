/*
 * Copyright 2026 Duck Apps Contributor
 * SPDX-License-Identifier: Apache-2.0
 */

package com.eltavine.duckdetector.features.systemproperties.data.repository

import com.eltavine.duckdetector.capability.systemproperties.domain.PropAreaValueRead
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertiesNativeSnapshot
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySeverity
import com.eltavine.duckdetector.features.systemproperties.data.rules.BuildPropertyRule
import com.eltavine.duckdetector.features.systemproperties.data.rules.buildPropertyRules
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodOutcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BuildPropertyConsistencyProbeTest {
    private val catalog = buildPropertyRules(sdkInt = 37, is64Bit = true)

    @Test
    fun `Build-only changes are caught across device build version and attestation fields`() {
        val fields = listOf("Build.MODEL", "Build.BRAND", "Build.DEVICE", "Build.PRODUCT", "Build.BOARD",
            "Build.MANUFACTURER", "Build.ID", "Build.DISPLAY", "Build.FINGERPRINT", "Build.TYPE", "Build.TAGS",
            "Build.VERSION.INCREMENTAL", "Build.VERSION.RELEASE", "Build.VERSION.SECURITY_PATCH",
            "Build.MODEL_FOR_ATTESTATION", "Build.DEVICE_FOR_ATTESTATION", "Build.BRAND_FOR_ATTESTATION",
            "Build.PRODUCT_FOR_ATTESTATION", "Build.MANUFACTURER_FOR_ATTESTATION")
        for (field in fields) {
            val rule = catalog.single { it.field == field }
            val probe = probe(listOf(rule), mapOf(field to "Spoofed"))
            val result = probe.inspect(snapshot(mapOf(rule.property to "Original")))

            assertEquals(field, SystemPropertySeverity.DANGER, result.signals.single().severity)
            assertTrue(result.signals.single().detail.orEmpty().contains("$field: \"Spoofed\""))
            assertTrue(result.signals.single().detail.orEmpty().contains("Mapped area (Build value): \"Original\""))
        }
    }

    @Test
    fun `snapshot requests include additional fields fallbacks and fingerprint components`() {
        val probe = probe(catalog, emptyMap())

        assertTrue(probe.propertyNames.containsAll(listOf("ro.build.id", "ro.product.board", "ro.build.date.utc",
            "ro.product.cpu.abilist64", "ro.product.model_for_attestation", "ro.product.vendor.model",
            "ro.product.name", "ro.build.version.incremental", "ro.build.version.sdk_full")))
    }

    @Test
    fun `different product and attestation values can each have consistent sources`() {
        val rules = catalog.filter { it.field in listOf("Build.MODEL", "Build.MODEL_FOR_ATTESTATION") }
        val probe = probe(rules, mapOf("Build.MODEL" to "Product model", "Build.MODEL_FOR_ATTESTATION" to "Factory model"))
        val result = probe.inspect(snapshot(mapOf("ro.product.model" to "Product model",
            "ro.product.model_for_attestation" to "Factory model", "ro.product.vendor.model" to "Unrelated")))

        assertTrue(result.complete)
        assertTrue(result.signals.isEmpty())
        assertFalse(result.method.detail.orEmpty().contains("Unrelated"))
    }

    @Test
    fun `all attestation fields select their own vendor fallback only for empty or unknown explicit values`() {
        for (rule in catalog.filter { it.fallbackProperty != null }) {
            for (explicit in listOf("", "unknown")) {
                val result = probe(listOf(rule), mapOf(rule.field to "Factory")).inspect(snapshot(
                    mapOf(rule.property to explicit, requireNotNull(rule.fallbackProperty) to "Factory"),
                ))
                assertTrue(result.complete)
                assertTrue(result.signals.isEmpty())
                assertEquals(rule.fallbackProperty, result.comparisons.single().property)
            }
        }
    }

    @Test
    fun `mapped values expose Build and libc changed together`() {
        val rule = catalog.single { it.field == "Build.MODEL" }
        val native = snapshot(mapOf(rule.property to "Spoofed")).let { values ->
            values.copy(rawPropertyReads = values.rawPropertyReads.map { it.copy(areaValue = "Factory") })
        }
        val result = probe(listOf(rule), mapOf(rule.field to "Spoofed")).inspect(native)

        assertEquals(SystemPropertiesMethodOutcome.DANGER, result.method.outcome)
        assertTrue(result.comparisons.single().nativeMismatch)
    }

    @Test
    fun `paired missing libc is not replaced by the earlier snapshot or vendor fallback`() {
        val rule = catalog.single { it.field == "Build.MODEL_FOR_ATTESTATION" }
        val native = snapshot(mapOf(rule.property to "Factory")).let { values ->
            values.copy(rawPropertyReads = values.rawPropertyReads.map { it.copy(libcValue = null) })
        }
        val result = probe(listOf(rule), mapOf(rule.field to "Factory")).inspect(native)

        assertEquals(rule.property, result.comparisons.single().property)
        assertTrue(result.comparisons.single().nativeMismatch)
        assertTrue(result.method.detail.orEmpty().contains("libc=<missing>"))
        assertFalse(result.complete)
    }

    @Test
    fun `paired libc sample takes precedence over older standalone value`() {
        val rule = catalog.single { it.field == "Build.MODEL" }
        val native = snapshot(mapOf(rule.property to "Factory")).copy(libcProperties = mapOf(rule.property to "Earlier"))

        assertTrue(probe(listOf(rule), mapOf(rule.field to "Factory")).inspect(native).signals.isEmpty())
    }

    @Test
    fun `missing mappings retain Build libc detection without reporting complete coverage`() {
        val rule = catalog.single { it.field == "Build.MODEL" }
        val native = snapshot(mapOf(rule.property to "Factory")).copy(rawPropertyReads = emptyList())
        val aligned = probe(listOf(rule), mapOf(rule.field to "Factory")).inspect(native)
        val different = probe(listOf(rule), mapOf(rule.field to "Spoofed")).inspect(native)

        assertEquals(SystemPropertiesMethodOutcome.SUPPORT, aligned.method.outcome)
        assertFalse(aligned.complete)
        assertEquals(SystemPropertiesMethodOutcome.DANGER, different.method.outcome)
    }

    @Test
    fun `no native observation does not establish an unset attestation property`() {
        val rule = catalog.single { it.field == "Build.MODEL_FOR_ATTESTATION" }
        val result = probe(listOf(rule), mapOf(rule.field to "Factory")).inspect(SystemPropertiesNativeSnapshot())

        assertEquals(rule.property, result.comparisons.single().property)
        assertFalse(result.complete)
        assertTrue(result.signals.isEmpty())
    }

    @Test
    fun `optional absent fields are separate from failed reads and required missing fields`() {
        val model = catalog.single { it.field == "Build.MODEL" }
        val optional = catalog.single { it.field == "Build.MODEL_FOR_ATTESTATION" }
        val native = snapshot(mapOf(model.property to "Factory", optional.property to "Factory"))
        val oldSystem = probe(listOf(model, optional), mapOf(model.field to "Factory")).inspect(native)
        val failed = BuildPropertyConsistencyProbe(listOf(model, optional), { Result.success(false) }) {
            mapOf(model.field to Result.success("Factory"), optional.field to Result.failure(IllegalAccessException()))
        }.inspect(native)
        val requiredMissing = probe(listOf(model), emptyMap()).inspect(native)

        assertTrue(oldSystem.complete)
        assertEquals(listOf(optional.field), oldSystem.unsupportedFields)
        assertFalse(failed.complete)
        assertTrue(failed.unsupportedFields.isEmpty())
        assertFalse(requiredMissing.complete)
    }

    @Test
    fun `Android 14 unknown attestation fields keep native comparisons active`() {
        val rule = buildPropertyRules(34, true).single { it.field == "Build.MODEL_FOR_ATTESTATION" }
        val native = snapshot(mapOf(rule.property to "Factory"))
        val result = probe(listOf(rule), mapOf(rule.field to "unknown")).inspect(native)

        assertFalse(result.complete)
        assertTrue(result.signals.isEmpty())
        val changed = native.copy(rawPropertyReads = native.rawPropertyReads.map { it.copy(libcValue = "Spoofed") })
        assertTrue(probe(listOf(rule), mapOf(rule.field to "unknown")).inspect(changed).signals.isNotEmpty())
    }

    @Test
    fun `unknown attestation exception does not hide newer systems or Android 14 vendor mismatches`() {
        for (sdk in listOf(35, 36, 37)) {
            val rule = buildPropertyRules(sdk, true).single { it.field == "Build.MODEL_FOR_ATTESTATION" }
            val result = probe(listOf(rule), mapOf(rule.field to "unknown"))
                .inspect(snapshot(mapOf(rule.property to "Factory")))
            assertTrue(result.comparisons.single().buildMismatch)
        }
        val rule = buildPropertyRules(34, true).single { it.field == "Build.MODEL_FOR_ATTESTATION" }
        val result = probe(listOf(rule), mapOf(rule.field to "unknown")).inspect(snapshot(
            mapOf(rule.property to "", requireNotNull(rule.fallbackProperty) to "Factory"),
        ))
        assertTrue(result.comparisons.single().buildMismatch)
    }

    @Test
    fun `unpaired empty libc reads do not establish a Build default or attestation fallback`() {
        val model = catalog.single { it.field == "Build.MODEL" }
        val attestation = catalog.single { it.field == "Build.MODEL_FOR_ATTESTATION" }
        val native = snapshot(mapOf(requireNotNull(attestation.fallbackProperty) to "Vendor"))
            .copy(libcProperties = mapOf(model.property to "", attestation.property to ""))
        val result = probe(listOf(model, attestation), mapOf(model.field to "Factory", attestation.field to "Factory"))
            .inspect(native)

        assertFalse(result.complete)
        assertTrue(result.signals.isEmpty())
        assertTrue(result.comparisons.all { !it.complete })
    }

    @Test
    fun `each native view selects its own attestation property`() {
        val rule = catalog.single { it.field == "Build.MODEL_FOR_ATTESTATION" }
        val native = snapshot(mapOf(rule.property to "unknown", requireNotNull(rule.fallbackProperty) to "Vendor"))
            .let { values -> values.copy(rawPropertyReads = values.rawPropertyReads.map {
                if (it.property == rule.property) it.copy(areaValue = "Factory") else it
            }) }
        val result = probe(listOf(rule), mapOf(rule.field to "Vendor")).inspect(native)

        assertTrue(result.comparisons.single().buildMismatch)
        assertTrue(result.comparisons.single().nativeMismatch)
        assertTrue(result.method.detail.orEmpty().contains("Native libc (Build value): \"Vendor\""))
        assertTrue(result.method.detail.orEmpty().contains("Mapped area (Build value): \"Factory\""))
    }

    @Test
    fun `unreadable explicit mapping leaves attestation mapped coverage incomplete`() {
        val rule = catalog.single { it.field == "Build.MODEL_FOR_ATTESTATION" }
        val native = snapshot(mapOf(requireNotNull(rule.fallbackProperty) to "Vendor"))
            .copy(libcProperties = mapOf(rule.property to "unknown"))
        val result = probe(listOf(rule), mapOf(rule.field to "Vendor")).inspect(native)

        assertFalse(result.complete)
        assertTrue(result.signals.isEmpty())
        assertTrue(result.method.detail.orEmpty().contains("Native libc (Build value): \"Vendor\""))
        assertTrue(result.method.detail.orEmpty().contains("Mapped area (Build value): <unavailable>"))
    }

    @Test
    fun `numeric boolean and ABI Build values match after framework conversion`() {
        val fields = mapOf("Build.TIME" to "1795996800000", "Build.VERSION.SDK_INT" to "37",
            "Build.IS_DEBUGGABLE" to "true", "Build.SUPPORTED_ABIS" to "arm64-v8a,armeabi-v7a")
        val rules = catalog.filter { it.field in fields }
        val native = snapshot(mapOf("ro.build.date.utc" to "1795996800", "ro.build.version.sdk" to "0x25",
            "ro.debuggable" to "1", "ro.product.cpu.abilist" to "arm64-v8a,armeabi-v7a,"))
        val result = probe(rules, fields).inspect(native)

        assertTrue(result.complete)
        assertTrue(result.signals.isEmpty())
        val changed = probe(rules, fields + ("Build.VERSION.SDK_INT" to "36")).inspect(native)
        assertEquals("Build.VERSION.SDK_INT", changed.comparisons.single { it.mismatch }.field)
    }

    @Test
    fun `derived fingerprint comparison includes native component differences`() {
        val rule = catalog.single { it.field == "Build.FINGERPRINT" }
        val native = snapshot(mapOf(rule.property to "", "ro.product.brand" to "Brand", "ro.product.name" to "Product",
            "ro.product.device" to "Device", "ro.build.version.release" to "17", "ro.build.id" to "ID",
            "ro.build.version.incremental" to "123", "ro.build.type" to "user", "ro.build.tags" to "release-keys"))
        val probe = probe(listOf(rule), mapOf(rule.field to "Brand/Product/Device:17/ID/123:user/release-keys"))
        val aligned = probe.inspect(native)
        val changed = probe.inspect(native.copy(rawPropertyReads = native.rawPropertyReads.map {
            if (it.property == "ro.product.device") it.copy(areaValue = "OtherDevice") else it
        }))

        assertTrue(aligned.complete)
        assertTrue(aligned.signals.isEmpty())
        assertTrue(changed.comparisons.single().buildMismatch)
        assertTrue(changed.comparisons.single().nativeMismatch)
    }

    @Test
    fun `case spaces and full names stay significant and appcompat names remain visible`() {
        val rule = catalog.single { it.field == "Build.MODEL" }
        val native = snapshot(mapOf(rule.property to "Model")).let { values ->
            values.copy(rawPropertyReads = values.rawPropertyReads.map {
                it.copy(areaProperty = "ro.appcompat_override.${rule.property}")
            })
        }
        for (build in listOf("model", "Model ", "Model Extra")) {
            val result = probe(listOf(rule), mapOf(rule.field to build)).inspect(native)
            assertEquals(SystemPropertiesMethodOutcome.DANGER, result.method.outcome)
            assertTrue(result.method.detail.orEmpty().contains("ro.appcompat_override.${rule.property}"))
        }
    }

    private fun probe(rules: List<BuildPropertyRule>, fields: Map<String, String?>) =
        BuildPropertyConsistencyProbe(rules, { Result.success(false) }) { fields.mapValues { Result.success(it.value) } }

    private fun snapshot(properties: Map<String, String>) = SystemPropertiesNativeSnapshot(
        available = true,
        libcProperties = properties,
        rawPropertyReads = properties.map { (property, value) -> PropAreaValueRead(property, "build_prop", value, value) },
    )
}
