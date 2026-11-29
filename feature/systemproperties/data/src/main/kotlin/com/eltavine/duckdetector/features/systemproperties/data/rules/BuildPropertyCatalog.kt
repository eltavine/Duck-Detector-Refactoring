/*
 * Copyright 2026 Duck Apps Contributor
 * SPDX-License-Identifier: Apache-2.0
 */

package com.eltavine.duckdetector.features.systemproperties.data.rules

internal enum class BuildPropertyFormat {
    STRING, STRING_LIST, STRING_SET, INT, JAVA_INT, BOOLEAN, INT_ONE, STRING_ONE,
    BUILD_ENG, BUILD_USERDEBUG, BUILD_USER, TIME, FINGERPRINT, SDK_FULL,
    FIRST_ABI, SECOND_ABI, ACTIVE_CODENAMES, RESOURCES_SDK, RESOURCES_SDK_FULL,
}

internal data class BuildPropertyRule(
    val field: String,
    val property: String,
    val format: BuildPropertyFormat = BuildPropertyFormat.STRING,
    val defaultValue: String = "unknown",
    val fallbackProperty: String? = null,
    val optional: Boolean = false,
    val dependencies: List<String> = emptyList(),
    val allowUnknownAttestation: Boolean = false,
) {
    val properties: List<String> = listOfNotNull(property, fallbackProperty) + dependencies
}

internal val fingerprintProperties = listOf(
    "ro.product.brand", "ro.product.name", "ro.product.device", "ro.build.version.release",
    "ro.build.id", "ro.build.version.incremental", "ro.build.type", "ro.build.tags",
)

// AOSP Build.java, android-10.0.0_r1 through android-17.0.0_r1
// Keep property names and conversions explicit so new fields can be reviewed one at a time
internal fun buildPropertyRules(sdkInt: Int, is64Bit: Boolean): List<BuildPropertyRule> {
    val processAbis = if (is64Bit) "ro.product.cpu.abilist64" else "ro.product.cpu.abilist32"
    val codenames = "ro.build.version.all_codenames"
    return listOf(
        BuildPropertyRule("Build.ID", "ro.build.id"),
        BuildPropertyRule("Build.DISPLAY", "ro.build.display.id"),
        BuildPropertyRule("Build.PRODUCT", "ro.product.name"),
        BuildPropertyRule("Build.DEVICE", "ro.product.device"),
        BuildPropertyRule("Build.BOARD", "ro.product.board"),
        BuildPropertyRule("Build.MANUFACTURER", "ro.product.manufacturer"),
        BuildPropertyRule("Build.BRAND", "ro.product.brand"),
        BuildPropertyRule("Build.MODEL", "ro.product.model"),
        BuildPropertyRule("Build.BOOTLOADER", "ro.bootloader"),
        BuildPropertyRule("Build.HARDWARE", "ro.hardware"),
        BuildPropertyRule("Build.TYPE", "ro.build.type"),
        BuildPropertyRule("Build.TAGS", "ro.build.tags"),
        BuildPropertyRule("Build.USER", "ro.build.user"),
        BuildPropertyRule("Build.HOST", "ro.build.host"),
        BuildPropertyRule("Build.TIME", "ro.build.date.utc", BuildPropertyFormat.TIME),
        BuildPropertyRule("Build.FINGERPRINT", "ro.build.fingerprint", BuildPropertyFormat.FINGERPRINT,
            dependencies = fingerprintProperties),
        BuildPropertyRule("Build.SOC_MANUFACTURER", "ro.soc.manufacturer", optional = true),
        BuildPropertyRule("Build.SOC_MODEL", "ro.soc.model", optional = true),
        BuildPropertyRule("Build.SKU", "ro.boot.hardware.sku", optional = true),
        BuildPropertyRule("Build.ODM_SKU", "ro.boot.product.hardware.sku", optional = true),
        BuildPropertyRule("Build.STRONGBOX_MANUFACTURER", "ro.strongbox.manufacturer",
            defaultValue = "unsupported", optional = true),
        BuildPropertyRule("Build.STRONGBOX_MODEL", "ro.strongbox.model",
            defaultValue = "unsupported", optional = true),
        BuildPropertyRule("Build.VBMETA_PUBLIC_KEY_DIGEST", "ro.boot.vbmeta.public_key_digest", optional = true),
        BuildPropertyRule("Build.SUPPORTED_ABIS", "ro.product.cpu.abilist", BuildPropertyFormat.STRING_LIST),
        BuildPropertyRule("Build.SUPPORTED_32_BIT_ABIS", "ro.product.cpu.abilist32", BuildPropertyFormat.STRING_LIST),
        BuildPropertyRule("Build.SUPPORTED_64_BIT_ABIS", "ro.product.cpu.abilist64", BuildPropertyFormat.STRING_LIST),
        BuildPropertyRule("Build.CPU_ABI", processAbis, BuildPropertyFormat.FIRST_ABI),
        BuildPropertyRule("Build.CPU_ABI2", processAbis, BuildPropertyFormat.SECOND_ABI),
        BuildPropertyRule("Build.IS_DEBUGGABLE", "ro.debuggable", BuildPropertyFormat.INT_ONE),
        BuildPropertyRule("Build.IS_ENG", "ro.build.type", BuildPropertyFormat.BUILD_ENG),
        BuildPropertyRule("Build.IS_USERDEBUG", "ro.build.type", BuildPropertyFormat.BUILD_USERDEBUG),
        BuildPropertyRule("Build.IS_USER", "ro.build.type", BuildPropertyFormat.BUILD_USER),
        // IS_EMULATOR changed from ro.kernel.qemu to ro.boot.qemu in Android 12
        BuildPropertyRule("Build.IS_EMULATOR", if (sdkInt >= 31) "ro.boot.qemu" else "ro.kernel.qemu",
            BuildPropertyFormat.STRING_ONE),
        BuildPropertyRule("Build.IS_TREBLE_ENABLED", "ro.treble.enabled", BuildPropertyFormat.BOOLEAN,
            optional = true),
        BuildPropertyRule("Build.IS_CONTAINER", "ro.boot.container", BuildPropertyFormat.BOOLEAN, optional = true),
        BuildPropertyRule("Build.IS_ARC", "ro.boot.container", BuildPropertyFormat.BOOLEAN, optional = true),
        BuildPropertyRule("Build.HW_TIMEOUT_MULTIPLIER", "ro.hw_timeout_multiplier", BuildPropertyFormat.INT,
            defaultValue = "1", optional = true),
        BuildPropertyRule("Build.VERSION.INCREMENTAL", "ro.build.version.incremental"),
        BuildPropertyRule("Build.VERSION.RELEASE", "ro.build.version.release"),
        BuildPropertyRule("Build.VERSION.RELEASE_OR_CODENAME", "ro.build.version.release_or_codename", optional = true),
        BuildPropertyRule("Build.VERSION.RELEASE_OR_PREVIEW_DISPLAY", "ro.build.version.release_or_preview_display",
            optional = true),
        BuildPropertyRule("Build.VERSION.BASE_OS", "ro.build.version.base_os", defaultValue = ""),
        BuildPropertyRule("Build.VERSION.SECURITY_PATCH", "ro.build.version.security_patch", defaultValue = ""),
        BuildPropertyRule("Build.VERSION.SDK", "ro.build.version.sdk"),
        BuildPropertyRule("Build.VERSION.SDK_INT", "ro.build.version.sdk", BuildPropertyFormat.INT),
        BuildPropertyRule("Build.VERSION.SDK_INT_FULL", "ro.build.version.sdk_full", BuildPropertyFormat.SDK_FULL,
            optional = true),
        BuildPropertyRule("Build.VERSION.DEVICE_INITIAL_SDK_INT", "ro.product.first_api_level", BuildPropertyFormat.INT,
            optional = true),
        BuildPropertyRule("Build.VERSION.FIRST_SDK_INT", "ro.product.first_api_level", BuildPropertyFormat.INT,
            optional = true),
        BuildPropertyRule("Build.VERSION.PREVIEW_SDK_INT", "ro.build.version.preview_sdk", BuildPropertyFormat.INT),
        BuildPropertyRule("Build.VERSION.PREVIEW_SDK_FINGERPRINT", "ro.build.version.preview_sdk_fingerprint",
            defaultValue = "REL"),
        BuildPropertyRule("Build.VERSION.CODENAME", "ro.build.version.codename"),
        BuildPropertyRule("Build.VERSION.ALL_CODENAMES", codenames, BuildPropertyFormat.STRING_LIST),
        BuildPropertyRule("Build.VERSION.ACTIVE_CODENAMES", codenames, BuildPropertyFormat.ACTIVE_CODENAMES),
        BuildPropertyRule("Build.VERSION.KNOWN_CODENAMES", "ro.build.version.known_codenames", BuildPropertyFormat.STRING_SET,
            optional = true),
        BuildPropertyRule("Build.VERSION.RESOURCES_SDK_INT", "ro.build.version.sdk", BuildPropertyFormat.RESOURCES_SDK,
            dependencies = listOf(codenames)),
        BuildPropertyRule("Build.VERSION.RESOURCES_SDK_INT_FULL", "ro.build.version.sdk_full",
            BuildPropertyFormat.RESOURCES_SDK_FULL, optional = true, dependencies = listOf(codenames)),
        BuildPropertyRule("Build.VERSION.MIN_SUPPORTED_TARGET_SDK_INT", "ro.build.version.min_supported_target_sdk",
            BuildPropertyFormat.INT),
        BuildPropertyRule("Build.VERSION.MEDIA_PERFORMANCE_CLASS", "ro.odm.build.media_performance_class",
            BuildPropertyFormat.JAVA_INT, optional = true),
    ) + listOf("PRODUCT" to "name", "DEVICE" to "device", "MANUFACTURER" to "manufacturer",
        "BRAND" to "brand", "MODEL" to "model").map { (field, property) ->
        BuildPropertyRule("Build.${field}_FOR_ATTESTATION", "ro.product.${property}_for_attestation",
            fallbackProperty = "ro.product.vendor.$property", optional = true,
            allowUnknownAttestation = sdkInt == 34)
    }
}
