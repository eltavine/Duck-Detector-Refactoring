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

package com.eltavine.duckdetector.features.systemproperties.domain

import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource

/**
 * Stable identities for the feature-owned property rule table.
 *
 * [canonicalDescription] keeps the original English wording for export; UI copy is selected from
 * the enum identity, never from that text. [property] is the technical property name.
 */
enum class SystemPropertiesRuleId(val property: String, val canonicalDescription: String) {
    ADB_ROOT_ACCESS_CONTROL("ro.secure", "ADB root access control"),
    SYSTEM_DEBUGGABILITY("ro.debuggable", "System debuggability"),
    ADB_AUTHENTICATION("ro.adb.secure", "ADB authentication"),
    ADB_ROOT_REQUEST("service.adb.root", "ADB root request"),
    USB_DEBUG_CONFIGURATION("persist.sys.usb.config", "USB debug configuration"),
    SELINUX_BOOT_STATUS("ro.boot.selinux", "SELinux boot status"),
    SELINUX_BUILD_STATUS("ro.build.selinux", "SELinux build status"),
    VERIFIED_BOOT_STATE("ro.boot.verifiedbootstate", "Verified boot state"),
    BOOTLOADER_LOCK_STATUS("ro.boot.flash.locked", "Bootloader lock status"),
    DM_VERITY_MODE("ro.boot.veritymode", "dm-verity mode"),
    VBMETA_DEVICE_STATE("ro.boot.vbmeta.device_state", "VBMeta device state"),
    VBMETA_HASH_ALGORITHM("ro.boot.vbmeta.hash_alg", "VBMeta hash algorithm"),
    AVB_VERSION("ro.boot.avb_version", "AVB version"),
    VBMETA_INVALIDATE_ON_ERROR("ro.boot.vbmeta.invalidate_on_error", "VBMeta invalidate on error"),
    SYSTEM_PARTITION_DM_VERITY("partition.system.verified", "System partition dm-verity"),
    VENDOR_PARTITION_DM_VERITY("partition.vendor.verified", "Vendor partition dm-verity"),
    PRODUCT_PARTITION_DM_VERITY("partition.product.verified", "Product partition dm-verity"),
    SYSTEM_EXT_PARTITION_DM_VERITY("partition.system_ext.verified", "System_ext partition dm-verity"),
    ODM_PARTITION_DM_VERITY("partition.odm.verified", "ODM partition dm-verity"),
    BUILD_TYPE("ro.build.type", "Build type"),
    BUILD_SIGNATURE_TAGS("ro.build.tags", "Build signature tags"),
    BUILD_FLAVOR("ro.build.flavor", "Build flavor"),
    DEVICE_ENCRYPTION_STATE("ro.crypto.state", "Device encryption state"),
    OEM_UNLOCK_ALLOWED("sys.oem_unlock_allowed", "OEM unlock allowed"),
    OEM_UNLOCK_SUPPORTED("ro.oem_unlock_supported", "OEM unlock supported"),
    MAGISK_DAEMON_SERVICE("init.svc.magisk_daemon", "Magisk daemon service"),
    MAGISK_SERVICE("init.svc.magisk_service", "Magisk service"),
    MAGISK_HIDE_STATUS("ro.magisk.hide", "Magisk Hide status"),
    DEVELOPER_OPTIONS_ENABLED("persist.sys.development_settings_enabled", "Developer options enabled"),
    CUSTOM_ROM_MOD_VERSION("ro.modversion", "Custom ROM mod version"),
    CYANOGENMOD_OR_LINEAGEOS_VERSION("ro.cm.version", "CyanogenMod or LineageOS version"),
    LINEAGEOS_VERSION("ro.lineage.version", "LineageOS version"),
    RESURRECTION_REMIX_VERSION("ro.resurrection.version", "Resurrection Remix version"),
    PARANOID_ANDROID_VERSION("ro.pa.version", "Paranoid Android version"),
    CRDROID_VERSION("ro.crdroid.version", "crDroid version"),
    PIXEL_EXPERIENCE_VERSION("ro.pixelexperience.version", "Pixel Experience version"),
    EVOLUTION_X_VERSION("ro.evolution.version", "Evolution X version"),
    HAVOC_OS_VERSION("ro.havoc.version", "Havoc-OS version"),
    MOCK_LOCATION_ALLOWED("ro.allow.mock.location", "Mock location allowed"),
    WARRANTY_STATUS_SAMSUNG("ro.boot.warranty_bit", "Warranty status (Samsung)"),
    WARRANTY_VOID_STATUS("ro.warranty_bit", "Warranty void status"),
    KNOX_STATE("ro.boot.knox.state", "Knox state"),
    ;

    companion object {
        fun byProperty(property: String): SystemPropertiesRuleId? =
            entries.firstOrNull { it.property == property }
    }
}

/** Stable identities for the feature-owned info property label table. */
enum class SystemPropertiesInfoLabel(val property: String, val canonicalLabel: String) {
    SYSTEM_FINGERPRINT("ro.build.fingerprint", "System fingerprint"),
    BOOT_IMAGE_FINGERPRINT("ro.bootimage.build.fingerprint", "Boot image fingerprint"),
    VENDOR_FINGERPRINT("ro.vendor.build.fingerprint", "Vendor fingerprint"),
    SYSTEM_PARTITION_FINGERPRINT("ro.system.build.fingerprint", "System partition fingerprint"),
    BUILD_DISPLAY_ID("ro.build.display.id", "Build display ID"),
    ANDROID_VERSION("ro.build.version.release", "Android version"),
    SDK_LEVEL("ro.build.version.sdk", "SDK level"),
    SECURITY_PATCH("ro.build.version.security_patch", "Security patch"),
    MODEL("ro.product.model", "Model"),
    BRAND("ro.product.brand", "Brand"),
    DEVICE_CODENAME("ro.product.device", "Device codename"),
    MANUFACTURER("ro.product.manufacturer", "Manufacturer"),
    MANUFACTURER_FOR_ATTESTATION(
        "ro.product.manufacturer_for_attestation",
        "Manufacturer for attestation",
    ),
    VENDOR_MANUFACTURER("ro.product.vendor.manufacturer", "Vendor manufacturer"),
    HARDWARE("ro.hardware", "Hardware"),
    VBMETA_HASH_ALGORITHM("ro.boot.vbmeta.hash_alg", "VBMeta hash algorithm"),
    VBMETA_SIZE("ro.boot.vbmeta.size", "VBMeta size"),
    VBMETA_DIGEST("ro.boot.vbmeta.digest", "VBMeta digest"),
    AVB_VERSION("ro.boot.avb_version", "AVB version"),
    ;

    companion object {
        fun byProperty(property: String): SystemPropertiesInfoLabel? =
            entries.firstOrNull { it.property == property }
    }
}

/** Stable identities for the three framework constants read by the feature. */
enum class SystemPropertiesBuildConstantId(val property: String, val canonicalDescription: String) {
    BUILD_TYPE("Build.TYPE", "Build type constant"),
    BUILD_TAGS("Build.TAGS", "Build signature tags"),
    BUILD_FINGERPRINT("Build.FINGERPRINT", "Framework fingerprint constant"),
}

/** Stable identities for method rows produced by the feature data layer. */
enum class SystemPropertiesMethodId(val canonicalLabel: String) {
    REFLECTION_API("Reflection API"),
    GETPROP_SNAPSHOT("getprop snapshot"),
    JVM_PROPERTY_FALLBACK("JVM property fallback"),
    NATIVE_LIBC("Native libc"),
    RAW_BOOT_PARAMS("Raw boot params"),
    BUILD_CONSTANTS("Build constants"),
    SOURCE_CONSISTENCY("Source consistency"),
    CROSS_CHECK_RULES("Cross-check rules"),
    PROP_AREA_LAYOUT("Prop area layout"),
    PROPERTY_CATALOG("Property catalog"),
    MAPPED_PROPERTY_VALUES("Mapped property values"),
    BUILD_PROPERTY_CONSISTENCY("Build property consistency"),
    PROPERTY_AREA_MTIMES("Prop area mtimes"),
}

/** Evidence of one Build field comparison; all values are raw technical output. */
data class SystemPropertiesBuildPropertyEvidence(
    val key: String,
    val libcValue: String?,
    val libcPairedMissing: Boolean,
    val mappedAreaValue: String?,
    val areaProperty: String?,
) {
    val includesAreaProperty: Boolean
        get() = areaProperty != null && areaProperty != key
}

data class SystemPropertiesBuildComparisonEvidence(
    val field: String,
    val buildValue: String?,
    val legacyUnknown: Boolean,
    val libcExpected: String?,
    val mappedExpected: String?,
    val properties: List<SystemPropertiesBuildPropertyEvidence>,
)

internal fun quoted(value: String?): String = value?.let { "\"$it\"" } ?: "<unavailable>"

/**
 * Canonical English detail for a Build comparison. The probe and the legacy export both use this
 * exact text so typed evidence cannot drift from the established diagnostic wording.
 */
fun SystemPropertiesBuildComparisonEvidence.canonicalDetail(): String = buildString {
    appendLine("$field: ${quoted(buildValue)}")
    if (legacyUnknown) appendLine("Android 14 unknown attestation field is not compared")
    appendLine("Native libc (Build value): ${quoted(libcExpected)}")
    appendLine("Mapped area (Build value): ${quoted(mappedExpected)}")
    for (property in properties) {
        val libc = when {
            property.libcPairedMissing -> "<missing>"
            else -> quoted(property.libcValue)
        }
        appendLine("${property.key}: libc=$libc, mapped=${quoted(property.mappedAreaValue)}")
        if (property.includesAreaProperty) appendLine("Area property: ${property.areaProperty}")
    }
}.trimEnd()

/**
 * Feature-owned typed meaning of a signal produced inside this feature. Shared capability
 * producers keep their own [SystemPropertySignalSemantics] value under [Shared]; truly opaque
 * output stays [Literal].
 */
sealed interface SystemPropertiesSignalSemantics {
    data object Literal : SystemPropertiesSignalSemantics

    data class Shared(
        val semantics: SystemPropertySignalSemantics,
    ) : SystemPropertiesSignalSemantics

    data class Rule(
        val ruleId: SystemPropertiesRuleId,
        val source: SystemPropertySource,
        val expectedSafeValue: String?,
        val crossCheckSourceCount: Int,
    ) : SystemPropertiesSignalSemantics

    data class AdbRoot(
        val adbRoot: String,
        val debuggable: String,
        val state: SystemPropertiesAdbRootState =
            SystemPropertiesAdbRootState.from(adbRoot, debuggable),
    ) : SystemPropertiesSignalSemantics

    data class Info(
        val property: String,
        val label: SystemPropertiesInfoLabel?,
    ) : SystemPropertiesSignalSemantics

    data class BuildConstant(
        val constant: SystemPropertiesBuildConstantId,
        val matchedPattern: String?,
    ) : SystemPropertiesSignalSemantics

    data class PropArea(
        val context: String,
        val holeCount: Int,
        val rawFindingDetail: String?,
    ) : SystemPropertiesSignalSemantics

    data class MappedProperty(
        val propertyName: String,
        val context: String,
        val areaProperty: String?,
        val areaValue: String,
        val libcValue: String?,
    ) : SystemPropertiesSignalSemantics

    data class BuildMismatch(
        val propertyName: String,
        val evidence: SystemPropertiesBuildComparisonEvidence,
    ) : SystemPropertiesSignalSemantics
}

/** Typed outcome of the service.adb.root / ro.debuggable combination. */
enum class SystemPropertiesAdbRootState {
    BOTH_ENABLED,
    ROOT_ONLY,
    DISABLED,
    UNUSUAL,
    ;

    companion object {
        fun from(adbRoot: String, debuggable: String): SystemPropertiesAdbRootState = when {
            adbRoot == "1" && debuggable == "1" -> BOTH_ENABLED
            adbRoot == "1" -> ROOT_ONLY
            adbRoot == "0" -> DISABLED
            else -> UNUSUAL
        }
    }
}

/** One signal paired with the typed meaning assigned by its feature producer. */
data class SystemPropertiesSignalEvidence(
    val signal: com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal,
    val semantics: SystemPropertiesSignalSemantics,
)

/** Parallel typed evidence for the three signal groups in [SystemPropertiesReport]. */
data class SystemPropertiesTypedEvidence(
    val propertySignals: List<SystemPropertiesSignalEvidence> = emptyList(),
    val propAreaSignals: List<SystemPropertiesSignalEvidence> = emptyList(),
    val infoSignals: List<SystemPropertiesSignalEvidence> = emptyList(),
)

/** Typed method details; every count mirrors the canonical method summary fields. */
sealed interface SystemPropertiesMethodSemantics {
    val methodId: SystemPropertiesMethodId

    data class HitCount(
        override val methodId: SystemPropertiesMethodId,
        val hits: Int,
    ) : SystemPropertiesMethodSemantics

    data class BuildConstants(
        val dangerCount: Int,
        val warningCount: Int,
        val signalCount: Int,
    ) : SystemPropertiesMethodSemantics {
        override val methodId: SystemPropertiesMethodId = SystemPropertiesMethodId.BUILD_CONSTANTS
    }

    data class SourceConsistency(
        val dangerCount: Int,
        val signalCount: Int,
        val anyReadSource: Boolean,
    ) : SystemPropertiesMethodSemantics {
        override val methodId: SystemPropertiesMethodId = SystemPropertiesMethodId.SOURCE_CONSISTENCY
    }

    data class CrossCheckRules(
        val dangerCount: Int,
        val signalCount: Int,
    ) : SystemPropertiesMethodSemantics {
        override val methodId: SystemPropertiesMethodId = SystemPropertiesMethodId.CROSS_CHECK_RULES
    }

    data class PropAreaLayout(
        val available: Boolean,
        val contextCount: Int,
        val holeCount: Int,
        val parseFailures: Int,
        val reviewCount: Int,
        val overlapContexts: List<String>,
        val hasDanger: Boolean,
    ) : SystemPropertiesMethodSemantics {
        override val methodId: SystemPropertiesMethodId = SystemPropertiesMethodId.PROP_AREA_LAYOUT
    }

    data class PropertyCatalog(
        val observedCount: Int,
        val totalCount: Int,
        val infoCount: Int,
        val hasDanger: Boolean,
        val hasWarning: Boolean,
        val anyObservedOrInfo: Boolean,
    ) : SystemPropertiesMethodSemantics {
        override val methodId: SystemPropertiesMethodId = SystemPropertiesMethodId.PROPERTY_CATALOG
    }

    data class MappedPropertyValues(
        val mismatchCount: Int,
        val checkedCount: Int,
        val areaCount: Int,
    ) : SystemPropertiesMethodSemantics {
        override val methodId: SystemPropertiesMethodId =
            SystemPropertiesMethodId.MAPPED_PROPERTY_VALUES
    }

    data class BuildPropertyConsistency(
        val comparisons: List<SystemPropertiesBuildComparisonEvidence>,
        val unsupportedFields: List<String>,
        val overridesActive: Boolean?,
        val mismatchCount: Int,
        val completeCount: Int,
    ) : SystemPropertiesMethodSemantics {
        override val methodId: SystemPropertiesMethodId =
            SystemPropertiesMethodId.BUILD_PROPERTY_CONSISTENCY

        val totalCount: Int get() = comparisons.size
        val complete: Boolean get() = comparisons.isNotEmpty() && completeCount == totalCount
    }
}
