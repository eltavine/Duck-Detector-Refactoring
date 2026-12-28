/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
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

package com.eltavine.duckdetector.features.systemproperties.presentation.copy

import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildConstantId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesFailureKind
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesInfoLabel
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesReport
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesRuleId

/** Builders that keep all copy composition inside the typed [UiText] contract. */
internal object SystemPropertiesCopyText {
    fun message(key: SystemPropertiesCopyKey, vararg args: TextArg): UiText =
        UiText.Message(key, args.toList())

    fun plural(key: SystemPropertiesCopyKey, count: Int, vararg args: TextArg): UiText =
        UiText.Plural(key, count.toLong(), args.toList())

    fun raw(value: String): UiText = UiText.Literal(value)

    /**
     * Feature-authored failure explanations use catalog copy; only MESSAGE carries a
     * producer-supplied diagnostic, which must stay verbatim and is never inferred from text.
     */
    fun failureText(
        report: SystemPropertiesReport,
        noEvidence: SystemPropertiesCopyKey,
        scanFailed: SystemPropertiesCopyKey,
        fallback: SystemPropertiesCopyKey,
    ): UiText = when (report.failureKind) {
        SystemPropertiesFailureKind.NO_EVIDENCE -> message(noEvidence)
        SystemPropertiesFailureKind.SCAN_FAILED -> message(scanFailed)
        SystemPropertiesFailureKind.MESSAGE ->
            report.errorMessage?.let { raw(it) } ?: message(fallback)
    }

    fun rawArg(value: String): TextArg = TextArg.Literal(value)

    fun count(value: Int): TextArg = TextArg.Count(value.toLong())

    fun nested(text: UiText): TextArg = TextArg.Nested(text)

    fun number(value: Int, key: SystemPropertiesCopyKey = SystemPropertiesCopyKey.NUMBER): UiText =
        message(key, count(value))

    fun lines(first: UiText, second: UiText): UiText =
        message(SystemPropertiesCopyKey.LINE_JOIN, nested(first), nested(second))

    fun inline(first: UiText, second: UiText): UiText =
        message(SystemPropertiesCopyKey.INLINE_SEPARATOR, nested(first), nested(second))

    fun blocks(first: UiText, second: UiText): UiText =
        message(SystemPropertiesCopyKey.DETAIL_BLOCKS, nested(first), nested(second))

    fun joinLines(lines: List<UiText>): UiText =
        if (lines.isEmpty()) raw("") else lines.reduce(::lines)

    fun ruleDescription(ruleId: SystemPropertiesRuleId): SystemPropertiesCopyKey = when (ruleId) {
        SystemPropertiesRuleId.ADB_ROOT_ACCESS_CONTROL -> SystemPropertiesCopyKey.RULE_ADB_ROOT_ACCESS_CONTROL
        SystemPropertiesRuleId.SYSTEM_DEBUGGABILITY -> SystemPropertiesCopyKey.RULE_SYSTEM_DEBUGGABILITY
        SystemPropertiesRuleId.ADB_AUTHENTICATION -> SystemPropertiesCopyKey.RULE_ADB_AUTHENTICATION
        SystemPropertiesRuleId.ADB_ROOT_REQUEST -> SystemPropertiesCopyKey.RULE_ADB_ROOT_REQUEST
        SystemPropertiesRuleId.USB_DEBUG_CONFIGURATION -> SystemPropertiesCopyKey.RULE_USB_DEBUG_CONFIGURATION
        SystemPropertiesRuleId.SELINUX_BOOT_STATUS -> SystemPropertiesCopyKey.RULE_SELINUX_BOOT_STATUS
        SystemPropertiesRuleId.SELINUX_BUILD_STATUS -> SystemPropertiesCopyKey.RULE_SELINUX_BUILD_STATUS
        SystemPropertiesRuleId.VERIFIED_BOOT_STATE -> SystemPropertiesCopyKey.RULE_VERIFIED_BOOT_STATE
        SystemPropertiesRuleId.BOOTLOADER_LOCK_STATUS -> SystemPropertiesCopyKey.RULE_BOOTLOADER_LOCK_STATUS
        SystemPropertiesRuleId.DM_VERITY_MODE -> SystemPropertiesCopyKey.RULE_DM_VERITY_MODE
        SystemPropertiesRuleId.VBMETA_DEVICE_STATE -> SystemPropertiesCopyKey.RULE_VBMETA_DEVICE_STATE
        SystemPropertiesRuleId.VBMETA_HASH_ALGORITHM -> SystemPropertiesCopyKey.RULE_VBMETA_HASH_ALGORITHM
        SystemPropertiesRuleId.AVB_VERSION -> SystemPropertiesCopyKey.RULE_AVB_VERSION
        SystemPropertiesRuleId.VBMETA_INVALIDATE_ON_ERROR -> SystemPropertiesCopyKey.RULE_VBMETA_INVALIDATE_ON_ERROR
        SystemPropertiesRuleId.SYSTEM_PARTITION_DM_VERITY -> SystemPropertiesCopyKey.RULE_SYSTEM_PARTITION_DM_VERITY
        SystemPropertiesRuleId.VENDOR_PARTITION_DM_VERITY -> SystemPropertiesCopyKey.RULE_VENDOR_PARTITION_DM_VERITY
        SystemPropertiesRuleId.PRODUCT_PARTITION_DM_VERITY -> SystemPropertiesCopyKey.RULE_PRODUCT_PARTITION_DM_VERITY
        SystemPropertiesRuleId.SYSTEM_EXT_PARTITION_DM_VERITY -> SystemPropertiesCopyKey.RULE_SYSTEM_EXT_PARTITION_DM_VERITY
        SystemPropertiesRuleId.ODM_PARTITION_DM_VERITY -> SystemPropertiesCopyKey.RULE_ODM_PARTITION_DM_VERITY
        SystemPropertiesRuleId.BUILD_TYPE -> SystemPropertiesCopyKey.RULE_BUILD_TYPE
        SystemPropertiesRuleId.BUILD_SIGNATURE_TAGS -> SystemPropertiesCopyKey.RULE_BUILD_SIGNATURE_TAGS
        SystemPropertiesRuleId.BUILD_FLAVOR -> SystemPropertiesCopyKey.RULE_BUILD_FLAVOR
        SystemPropertiesRuleId.DEVICE_ENCRYPTION_STATE -> SystemPropertiesCopyKey.RULE_DEVICE_ENCRYPTION_STATE
        SystemPropertiesRuleId.OEM_UNLOCK_ALLOWED -> SystemPropertiesCopyKey.RULE_OEM_UNLOCK_ALLOWED
        SystemPropertiesRuleId.OEM_UNLOCK_SUPPORTED -> SystemPropertiesCopyKey.RULE_OEM_UNLOCK_SUPPORTED
        SystemPropertiesRuleId.MAGISK_DAEMON_SERVICE -> SystemPropertiesCopyKey.RULE_MAGISK_DAEMON_SERVICE
        SystemPropertiesRuleId.MAGISK_SERVICE -> SystemPropertiesCopyKey.RULE_MAGISK_SERVICE
        SystemPropertiesRuleId.MAGISK_HIDE_STATUS -> SystemPropertiesCopyKey.RULE_MAGISK_HIDE_STATUS
        SystemPropertiesRuleId.DEVELOPER_OPTIONS_ENABLED -> SystemPropertiesCopyKey.RULE_DEVELOPER_OPTIONS_ENABLED
        SystemPropertiesRuleId.CUSTOM_ROM_MOD_VERSION -> SystemPropertiesCopyKey.RULE_CUSTOM_ROM_MOD_VERSION
        SystemPropertiesRuleId.CYANOGENMOD_OR_LINEAGEOS_VERSION ->
            SystemPropertiesCopyKey.RULE_CYANOGENMOD_OR_LINEAGEOS_VERSION
        SystemPropertiesRuleId.LINEAGEOS_VERSION -> SystemPropertiesCopyKey.RULE_LINEAGEOS_VERSION
        SystemPropertiesRuleId.RESURRECTION_REMIX_VERSION -> SystemPropertiesCopyKey.RULE_RESURRECTION_REMIX_VERSION
        SystemPropertiesRuleId.PARANOID_ANDROID_VERSION -> SystemPropertiesCopyKey.RULE_PARANOID_ANDROID_VERSION
        SystemPropertiesRuleId.CRDROID_VERSION -> SystemPropertiesCopyKey.RULE_CRDROID_VERSION
        SystemPropertiesRuleId.PIXEL_EXPERIENCE_VERSION -> SystemPropertiesCopyKey.RULE_PIXEL_EXPERIENCE_VERSION
        SystemPropertiesRuleId.EVOLUTION_X_VERSION -> SystemPropertiesCopyKey.RULE_EVOLUTION_X_VERSION
        SystemPropertiesRuleId.HAVOC_OS_VERSION -> SystemPropertiesCopyKey.RULE_HAVOC_OS_VERSION
        SystemPropertiesRuleId.MOCK_LOCATION_ALLOWED -> SystemPropertiesCopyKey.RULE_MOCK_LOCATION_ALLOWED
        SystemPropertiesRuleId.WARRANTY_STATUS_SAMSUNG -> SystemPropertiesCopyKey.RULE_WARRANTY_STATUS_SAMSUNG
        SystemPropertiesRuleId.WARRANTY_VOID_STATUS -> SystemPropertiesCopyKey.RULE_WARRANTY_VOID_STATUS
        SystemPropertiesRuleId.KNOX_STATE -> SystemPropertiesCopyKey.RULE_KNOX_STATE
    }

    fun infoLabel(label: SystemPropertiesInfoLabel): SystemPropertiesCopyKey = when (label) {
        SystemPropertiesInfoLabel.SYSTEM_FINGERPRINT -> SystemPropertiesCopyKey.INFO_SYSTEM_FINGERPRINT
        SystemPropertiesInfoLabel.BOOT_IMAGE_FINGERPRINT -> SystemPropertiesCopyKey.INFO_BOOT_IMAGE_FINGERPRINT
        SystemPropertiesInfoLabel.VENDOR_FINGERPRINT -> SystemPropertiesCopyKey.INFO_VENDOR_FINGERPRINT
        SystemPropertiesInfoLabel.SYSTEM_PARTITION_FINGERPRINT ->
            SystemPropertiesCopyKey.INFO_SYSTEM_PARTITION_FINGERPRINT
        SystemPropertiesInfoLabel.BUILD_DISPLAY_ID -> SystemPropertiesCopyKey.INFO_BUILD_DISPLAY_ID
        SystemPropertiesInfoLabel.ANDROID_VERSION -> SystemPropertiesCopyKey.INFO_ANDROID_VERSION
        SystemPropertiesInfoLabel.SDK_LEVEL -> SystemPropertiesCopyKey.INFO_SDK_LEVEL
        SystemPropertiesInfoLabel.SECURITY_PATCH -> SystemPropertiesCopyKey.INFO_SECURITY_PATCH
        SystemPropertiesInfoLabel.MODEL -> SystemPropertiesCopyKey.INFO_MODEL
        SystemPropertiesInfoLabel.BRAND -> SystemPropertiesCopyKey.INFO_BRAND
        SystemPropertiesInfoLabel.DEVICE_CODENAME -> SystemPropertiesCopyKey.INFO_DEVICE_CODENAME
        SystemPropertiesInfoLabel.MANUFACTURER -> SystemPropertiesCopyKey.INFO_MANUFACTURER
        SystemPropertiesInfoLabel.MANUFACTURER_FOR_ATTESTATION ->
            SystemPropertiesCopyKey.INFO_MANUFACTURER_FOR_ATTESTATION
        SystemPropertiesInfoLabel.VENDOR_MANUFACTURER -> SystemPropertiesCopyKey.INFO_VENDOR_MANUFACTURER
        SystemPropertiesInfoLabel.HARDWARE -> SystemPropertiesCopyKey.INFO_HARDWARE
        SystemPropertiesInfoLabel.VBMETA_HASH_ALGORITHM -> SystemPropertiesCopyKey.INFO_VBMETA_HASH_ALGORITHM
        SystemPropertiesInfoLabel.VBMETA_SIZE -> SystemPropertiesCopyKey.INFO_VBMETA_SIZE
        SystemPropertiesInfoLabel.VBMETA_DIGEST -> SystemPropertiesCopyKey.INFO_VBMETA_DIGEST
        SystemPropertiesInfoLabel.AVB_VERSION -> SystemPropertiesCopyKey.INFO_AVB_VERSION
    }

    fun buildConstantLabel(constant: SystemPropertiesBuildConstantId): SystemPropertiesCopyKey = when (constant) {
        SystemPropertiesBuildConstantId.BUILD_TYPE -> SystemPropertiesCopyKey.BUILD_CONSTANT_BUILD_TYPE
        SystemPropertiesBuildConstantId.BUILD_TAGS -> SystemPropertiesCopyKey.BUILD_CONSTANT_BUILD_TAGS
        SystemPropertiesBuildConstantId.BUILD_FINGERPRINT -> SystemPropertiesCopyKey.BUILD_CONSTANT_BUILD_FINGERPRINT
    }

    fun methodLabel(methodId: SystemPropertiesMethodId): SystemPropertiesCopyKey = when (methodId) {
        SystemPropertiesMethodId.REFLECTION_API -> SystemPropertiesCopyKey.METHOD_REFLECTION_API
        SystemPropertiesMethodId.GETPROP_SNAPSHOT -> SystemPropertiesCopyKey.METHOD_GETPROP_SNAPSHOT
        SystemPropertiesMethodId.JVM_PROPERTY_FALLBACK -> SystemPropertiesCopyKey.METHOD_JVM_PROPERTY_FALLBACK
        SystemPropertiesMethodId.NATIVE_LIBC -> SystemPropertiesCopyKey.METHOD_NATIVE_LIBC
        SystemPropertiesMethodId.RAW_BOOT_PARAMS -> SystemPropertiesCopyKey.METHOD_RAW_BOOT_PARAMS
        SystemPropertiesMethodId.BUILD_CONSTANTS -> SystemPropertiesCopyKey.METHOD_BUILD_CONSTANTS
        SystemPropertiesMethodId.SOURCE_CONSISTENCY -> SystemPropertiesCopyKey.METHOD_SOURCE_CONSISTENCY
        SystemPropertiesMethodId.CROSS_CHECK_RULES -> SystemPropertiesCopyKey.METHOD_CROSS_CHECK_RULES
        SystemPropertiesMethodId.PROP_AREA_LAYOUT -> SystemPropertiesCopyKey.METHOD_PROP_AREA_LAYOUT
        SystemPropertiesMethodId.PROPERTY_CATALOG -> SystemPropertiesCopyKey.METHOD_PROPERTY_CATALOG
        SystemPropertiesMethodId.MAPPED_PROPERTY_VALUES -> SystemPropertiesCopyKey.METHOD_MAPPED_PROPERTY_VALUES
        SystemPropertiesMethodId.BUILD_PROPERTY_CONSISTENCY ->
            SystemPropertiesCopyKey.METHOD_BUILD_PROPERTY_CONSISTENCY
        SystemPropertiesMethodId.PROPERTY_AREA_MTIMES -> SystemPropertiesCopyKey.METHOD_PROPERTY_AREA_MTIMES
    }

    fun sourceLabel(source: SystemPropertySource): SystemPropertiesCopyKey = when (source) {
        SystemPropertySource.REFLECTION -> SystemPropertiesCopyKey.SOURCE_LABEL_REFLECTION
        SystemPropertySource.GETPROP -> SystemPropertiesCopyKey.SOURCE_LABEL_GETPROP
        SystemPropertySource.JVM -> SystemPropertiesCopyKey.SOURCE_LABEL_JVM
        SystemPropertySource.BUILD -> SystemPropertiesCopyKey.SOURCE_LABEL_BUILD
        SystemPropertySource.NATIVE_LIBC -> SystemPropertiesCopyKey.SOURCE_LABEL_NATIVE_LIBC
        SystemPropertySource.CMDLINE -> SystemPropertiesCopyKey.SOURCE_LABEL_CMDLINE
        SystemPropertySource.BOOTCONFIG -> SystemPropertiesCopyKey.SOURCE_LABEL_BOOTCONFIG
    }
}
