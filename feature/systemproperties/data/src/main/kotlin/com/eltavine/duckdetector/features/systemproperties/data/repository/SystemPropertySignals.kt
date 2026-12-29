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

package com.eltavine.duckdetector.features.systemproperties.data.repository

import android.os.Build
import com.eltavine.duckdetector.capability.systemproperties.domain.MultiSourcePropertyRead
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertiesNativeSnapshot
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertyCategory
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySeverity
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import com.eltavine.duckdetector.features.systemproperties.data.rules.SystemPropertiesCatalog
import com.eltavine.duckdetector.features.systemproperties.data.rules.SystemPropertyRule
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesAdbRootState
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildConstantId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesInfoLabel
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesRuleId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesSignalEvidence
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesSignalSemantics

internal fun SystemPropertiesRepository.buildRuleSignal(
    rule: SystemPropertyRule,
    read: MultiSourcePropertyRead,
): SystemPropertySignal = buildRuleEvidence(rule, read).signal

internal fun SystemPropertiesRepository.buildRuleEvidence(
    rule: SystemPropertyRule,
    read: MultiSourcePropertyRead,
): SystemPropertiesSignalEvidence {
    val severity = when {
        matchesDanger(rule, read.preferredValue) -> SystemPropertySeverity.DANGER
        matchesWarning(rule, read.preferredValue) -> SystemPropertySeverity.WARNING
        rule.expectedSafeValue?.equals(
            read.preferredValue,
            ignoreCase = true
        ) == true -> SystemPropertySeverity.SAFE

        else -> SystemPropertySeverity.NEUTRAL
    }

    val crossCheckCount = read.sourceValues.count { it.value.isNotBlank() }
    val signal = SystemPropertySignal(
        property = rule.property,
        description = rule.description,
        value = read.preferredValue,
        category = rule.category,
        severity = severity,
        source = read.preferredSource,
        detail = buildString {
            append(rule.description)
            append(" via ")
            append(sourceLabel(read.preferredSource))
            rule.expectedSafeValue?.let { safe ->
                append(". Expected safe value: ")
                append(safe)
            }
            if (crossCheckCount > 1) {
                append(". Cross-checked across ")
                append(crossCheckCount)
                append(" sources.")
            }
        },
    )
    val semantics = SystemPropertiesRuleId.byProperty(rule.property)?.let { ruleId ->
        SystemPropertiesSignalSemantics.Rule(
            ruleId = ruleId,
            source = read.preferredSource,
            expectedSafeValue = rule.expectedSafeValue,
            crossCheckSourceCount = crossCheckCount,
        )
    } ?: SystemPropertiesSignalSemantics.Literal
    return SystemPropertiesSignalEvidence(signal, semantics)
}

internal fun SystemPropertiesRepository.buildAdbRootSignal(
    cache: MutableMap<String, MultiSourcePropertyRead>,
    nativeSnapshot: SystemPropertiesNativeSnapshot,
): SystemPropertySignal? = buildAdbRootEvidence(cache, nativeSnapshot)?.signal

internal fun SystemPropertiesRepository.buildAdbRootEvidence(
    cache: MutableMap<String, MultiSourcePropertyRead>,
    nativeSnapshot: SystemPropertiesNativeSnapshot,
): SystemPropertiesSignalEvidence? {
    val adbRoot = readUtils.readProperty(
        property = SERVICE_ADB_ROOT,
        category = SystemPropertyCategory.SECURITY_CORE,
        cache = cache,
        nativeSnapshot = nativeSnapshot,
    )
    if (adbRoot.preferredValue.isBlank()) {
        return null
    }
    val debuggable = readUtils.readProperty(
        property = "ro.debuggable",
        category = SystemPropertyCategory.SECURITY_CORE,
        cache = cache,
        nativeSnapshot = nativeSnapshot,
    ).preferredValue
    val state = SystemPropertiesAdbRootState.from(adbRoot.preferredValue, debuggable)
    val severity = when (state) {
        SystemPropertiesAdbRootState.BOTH_ENABLED -> SystemPropertySeverity.DANGER
        SystemPropertiesAdbRootState.ROOT_ONLY -> SystemPropertySeverity.WARNING
        SystemPropertiesAdbRootState.DISABLED -> SystemPropertySeverity.SAFE
        SystemPropertiesAdbRootState.UNUSUAL -> SystemPropertySeverity.NEUTRAL
    }
    val detail = when (state) {
        SystemPropertiesAdbRootState.BOTH_ENABLED ->
            "adbd can remain root because service.adb.root=1 and ro.debuggable=1."

        SystemPropertiesAdbRootState.ROOT_ONLY ->
            "service.adb.root is set, but ro.debuggable=$debuggable means adbd may not actually stay root."

        SystemPropertiesAdbRootState.DISABLED ->
            "ADB root property is disabled."

        SystemPropertiesAdbRootState.UNUSUAL ->
            "ADB root property is present but does not match the usual production values."
    }
    val signal = SystemPropertySignal(
        property = SERVICE_ADB_ROOT,
        description = "ADB root request",
        value = adbRoot.preferredValue,
        category = SystemPropertyCategory.SECURITY_CORE,
        severity = severity,
        source = adbRoot.preferredSource,
        detail = detail,
    )
    return SystemPropertiesSignalEvidence(
        signal = signal,
        semantics = SystemPropertiesSignalSemantics.AdbRoot(adbRoot.preferredValue, debuggable, state),
    )
}

internal fun SystemPropertiesRepository.buildInfoSignal(
    property: String,
    read: MultiSourcePropertyRead,
): SystemPropertySignal = buildInfoEvidence(property, read).signal

internal fun SystemPropertiesRepository.buildInfoEvidence(
    property: String,
    read: MultiSourcePropertyRead,
): SystemPropertiesSignalEvidence {
    val signal = SystemPropertySignal(
        property = property,
        description = friendlyInfoLabel(property),
        value = read.preferredValue,
        category = read.category,
        severity = SystemPropertySeverity.NEUTRAL,
        source = read.preferredSource,
        detail = "Collected via ${sourceLabel(read.preferredSource)}.",
    )
    return SystemPropertiesSignalEvidence(
        signal,
        SystemPropertiesSignalSemantics.Info(property, SystemPropertiesInfoLabel.byProperty(property)),
    )
}

internal fun SystemPropertiesRepository.buildBuildConstantSignals(): List<SystemPropertySignal> =
    buildBuildConstantEvidence().map { it.signal }

internal fun SystemPropertiesRepository.buildBuildConstantEvidence(): List<SystemPropertiesSignalEvidence> {
    val signals = mutableListOf<SystemPropertiesSignalEvidence>()

    Build.TYPE.takeIf { it.isNotBlank() }?.let { type ->
        val severity = when (type.lowercase()) {
            "eng", "userdebug" -> SystemPropertySeverity.DANGER
            "user" -> SystemPropertySeverity.SAFE
            else -> SystemPropertySeverity.NEUTRAL
        }
        val signal = SystemPropertySignal(
            property = "Build.TYPE",
            description = "Build type constant",
            value = type,
            category = SystemPropertyCategory.BUILD_PROFILE,
            severity = severity,
            source = SystemPropertySource.BUILD,
            detail = "Collected from android.os.Build.TYPE.",
        )
        signals += SystemPropertiesSignalEvidence(
            signal,
            SystemPropertiesSignalSemantics.BuildConstant(
                SystemPropertiesBuildConstantId.BUILD_TYPE,
                matchedPattern = null,
            ),
        )
    }

    Build.TAGS?.takeIf { it.isNotBlank() }?.let { tags ->
        val severity = when {
            tags.contains("test-keys", ignoreCase = true) ||
                    tags.contains(
                        "dev-keys",
                        ignoreCase = true
                    ) -> SystemPropertySeverity.DANGER

            tags.contains("release-keys", ignoreCase = true) -> SystemPropertySeverity.SAFE
            else -> SystemPropertySeverity.NEUTRAL
        }
        val signal = SystemPropertySignal(
            property = "Build.TAGS",
            description = "Build signature tags",
            value = tags,
            category = SystemPropertyCategory.BUILD_PROFILE,
            severity = severity,
            source = SystemPropertySource.BUILD,
            detail = "Collected from android.os.Build.TAGS.",
        )
        signals += SystemPropertiesSignalEvidence(
            signal,
            SystemPropertiesSignalSemantics.BuildConstant(
                SystemPropertiesBuildConstantId.BUILD_TAGS,
                matchedPattern = null,
            ),
        )
    }

    Build.FINGERPRINT.takeIf { it.isNotBlank() }?.let { fingerprint ->
        val matchedPattern =
            SystemPropertiesCatalog.suspiciousFingerprintPatterns.firstOrNull { pattern ->
                fingerprint.contains(pattern, ignoreCase = true)
            }
        val signal = SystemPropertySignal(
            property = "Build.FINGERPRINT",
            description = "Framework fingerprint constant",
            value = fingerprint,
            category = SystemPropertyCategory.BUILD_PROFILE,
            severity = if (matchedPattern != null) {
                SystemPropertySeverity.WARNING
            } else {
                SystemPropertySeverity.SAFE
            },
            source = SystemPropertySource.BUILD,
            detail = matchedPattern?.let { "Suspicious fingerprint pattern matched '$it'." }
                ?: "Collected from android.os.Build.FINGERPRINT.",
        )
        signals += SystemPropertiesSignalEvidence(
            signal,
            SystemPropertiesSignalSemantics.BuildConstant(
                SystemPropertiesBuildConstantId.BUILD_FINGERPRINT,
                matchedPattern = matchedPattern,
            ),
        )
    }

    return signals
}

internal fun SystemPropertiesRepository.buildPropAreaSignals(
    nativeSnapshot: SystemPropertiesNativeSnapshot,
): List<SystemPropertySignal> = buildPropAreaEvidence(nativeSnapshot).map { it.signal }

internal fun SystemPropertiesRepository.buildPropAreaEvidence(
    nativeSnapshot: SystemPropertiesNativeSnapshot,
): List<SystemPropertiesSignalEvidence> {
    return nativeSnapshot.propAreaFindings.filterNot { it.allocationOverlap }.map { finding ->
        val signal = SystemPropertySignal(
            property = if (finding.holeCount > 0) "prop_area hole: ${finding.context}" else "prop_area metadata: ${finding.context}",
            description = if (finding.holeCount > 0) "Raw property area layout residue" else "Property area metadata observation",
            value = if (finding.holeCount > 0) "${finding.holeCount} hole(s)" else "Metadata differs",
            category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
            severity = if (finding.holeCount > 0) propAreaSeverity(finding.context) else SystemPropertySeverity.WARNING,
            source = SystemPropertySource.NATIVE_LIBC,
            detail = buildString {
                append("Context: ")
                append(finding.context)
                append(". ")
                append(finding.detail.ifBlank { "Found hole in prop area: ${finding.context}" })
                append(". Native /dev/__properties__ layout scan.")
            },
        )
        SystemPropertiesSignalEvidence(
            signal,
            SystemPropertiesSignalSemantics.PropArea(
                context = finding.context,
                holeCount = finding.holeCount,
                rawFindingDetail = finding.detail.takeIf { it.isNotBlank() },
            ),
        )
    }
}

internal fun SystemPropertiesRepository.matchesDanger(
    rule: SystemPropertyRule,
    value: String,
): Boolean {
    if (rule.dangerousValues.contains("*") && value.isNotBlank()) {
        return true
    }
    return rule.dangerousValues.any { danger ->
        danger.equals(value, ignoreCase = true)
    }
}

internal fun SystemPropertiesRepository.matchesWarning(
    rule: SystemPropertyRule,
    value: String,
): Boolean {
    return rule.warningValues.any { warning ->
        warning.equals(value, ignoreCase = true)
    }
}

internal fun SystemPropertiesRepository.friendlyInfoLabel(
    property: String,
): String {
    return when (property) {
        "ro.build.fingerprint" -> "System fingerprint"
        "ro.bootimage.build.fingerprint" -> "Boot image fingerprint"
        "ro.vendor.build.fingerprint" -> "Vendor fingerprint"
        "ro.system.build.fingerprint" -> "System partition fingerprint"
        "ro.build.display.id" -> "Build display ID"
        "ro.build.version.release" -> "Android version"
        "ro.build.version.sdk" -> "SDK level"
        "ro.build.version.security_patch" -> "Security patch"
        "ro.product.model" -> "Model"
        "ro.product.brand" -> "Brand"
        "ro.product.device" -> "Device codename"
        "ro.product.manufacturer" -> "Manufacturer"
        "ro.product.manufacturer_for_attestation" -> "Manufacturer for attestation"
        "ro.product.vendor.manufacturer" -> "Vendor manufacturer"
        "ro.hardware" -> "Hardware"
        "ro.boot.vbmeta.hash_alg" -> "VBMeta hash algorithm"
        "ro.boot.vbmeta.size" -> "VBMeta size"
        "ro.boot.vbmeta.digest" -> "VBMeta digest"
        "ro.boot.avb_version" -> "AVB version"
        else -> property
    }
}

internal fun SystemPropertiesRepository.sourceLabel(
    source: SystemPropertySource,
): String {
    return when (source) {
        SystemPropertySource.REFLECTION -> "reflection"
        SystemPropertySource.GETPROP -> "getprop"
        SystemPropertySource.JVM -> "System.getProperty"
        SystemPropertySource.BUILD -> "Build constant"
        SystemPropertySource.NATIVE_LIBC -> "native libc"
        SystemPropertySource.CMDLINE -> "/proc/cmdline"
        SystemPropertySource.BOOTCONFIG -> "/proc/bootconfig"
    }
}

internal const val SERVICE_ADB_ROOT = "service.adb.root"

internal fun propAreaSeverity(context: String): SystemPropertySeverity {
    val lowered = context.lowercase()
    return if ("adbd_config_prop" in lowered || "shell_prop" in lowered) {
        SystemPropertySeverity.DANGER
    } else {
        SystemPropertySeverity.WARNING
    }
}
