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
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySeverity
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal
import com.eltavine.duckdetector.features.systemproperties.data.rules.SystemPropertiesCatalog
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodOutcome
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodResult
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodSemantics

internal fun buildMethods(
    ruleSignals: List<SystemPropertySignal>,
    infoSignals: List<SystemPropertySignal>,
    reflectionHitCount: Int,
    getpropHitCount: Int,
    jvmHitCount: Int,
    nativeHitCount: Int,
    bootParamHitCount: Int,
    observedRuleCount: Int,
    buildSignals: List<SystemPropertySignal>,
    sourceSignals: List<SystemPropertySignal>,
    consistencySignals: List<SystemPropertySignal>,
    propAreaSignals: List<SystemPropertySignal>,
    propAreaAvailable: Boolean,
    propAreaContextCount: Int,
    propAreaHoleCount: Int,
    propAreaParseFailures: Int = 0,
    propAreaOverlapContexts: List<String> = emptyList(),
): List<SystemPropertiesMethodResult> {
    val buildDangerCount = buildSignals.count { it.severity == SystemPropertySeverity.DANGER }
    val buildWarningCount = buildSignals.count { it.severity == SystemPropertySeverity.WARNING }
    val sourceDangerCount = sourceSignals.count { it.severity == SystemPropertySeverity.DANGER }
    val consistencyDangerCount =
        consistencySignals.count { it.severity == SystemPropertySeverity.DANGER }

    return listOf(
        SystemPropertiesMethodResult(
            label = SystemPropertiesMethodId.REFLECTION_API.canonicalLabel,
            summary = if (reflectionHitCount > 0) "$reflectionHitCount hit(s)" else "Unavailable",
            outcome = if (reflectionHitCount > 0) {
                SystemPropertiesMethodOutcome.CLEAN
            } else {
                SystemPropertiesMethodOutcome.SUPPORT
            },
            detail = "android.os.SystemProperties reflection reads.",
            semantics = SystemPropertiesMethodSemantics.HitCount(
                SystemPropertiesMethodId.REFLECTION_API,
                reflectionHitCount,
            ),
        ),
        SystemPropertiesMethodResult(
            label = SystemPropertiesMethodId.GETPROP_SNAPSHOT.canonicalLabel,
            summary = if (getpropHitCount > 0) "$getpropHitCount hit(s)" else "Unavailable",
            outcome = if (getpropHitCount > 0) {
                SystemPropertiesMethodOutcome.CLEAN
            } else {
                SystemPropertiesMethodOutcome.SUPPORT
            },
            detail = "Single getprop dump parsed once and reused for cross-checks.",
            semantics = SystemPropertiesMethodSemantics.HitCount(
                SystemPropertiesMethodId.GETPROP_SNAPSHOT,
                getpropHitCount,
            ),
        ),
        SystemPropertiesMethodResult(
            label = SystemPropertiesMethodId.JVM_PROPERTY_FALLBACK.canonicalLabel,
            summary = if (jvmHitCount > 0) "$jvmHitCount fallback(s)" else "Not needed",
            outcome = if (jvmHitCount > 0) {
                SystemPropertiesMethodOutcome.SUPPORT
            } else {
                SystemPropertiesMethodOutcome.CLEAN
            },
            detail = "System.getProperty fallback reads.",
            semantics = SystemPropertiesMethodSemantics.HitCount(
                SystemPropertiesMethodId.JVM_PROPERTY_FALLBACK,
                jvmHitCount,
            ),
        ),
        SystemPropertiesMethodResult(
            label = SystemPropertiesMethodId.NATIVE_LIBC.canonicalLabel,
            summary = if (nativeHitCount > 0) "$nativeHitCount hit(s)" else "Unavailable",
            outcome = if (nativeHitCount > 0) {
                SystemPropertiesMethodOutcome.CLEAN
            } else {
                SystemPropertiesMethodOutcome.SUPPORT
            },
            detail = "Native libc property cross-checks using the callback-based system property API.",
            semantics = SystemPropertiesMethodSemantics.HitCount(
                SystemPropertiesMethodId.NATIVE_LIBC,
                nativeHitCount,
            ),
        ),
        SystemPropertiesMethodResult(
            label = SystemPropertiesMethodId.RAW_BOOT_PARAMS.canonicalLabel,
            summary = if (bootParamHitCount > 0) "$bootParamHitCount hit(s)" else "Unavailable",
            outcome = if (bootParamHitCount > 0) {
                SystemPropertiesMethodOutcome.CLEAN
            } else {
                SystemPropertiesMethodOutcome.SUPPORT
            },
            detail = "androidboot.* values from /proc/cmdline and /proc/bootconfig.",
            semantics = SystemPropertiesMethodSemantics.HitCount(
                SystemPropertiesMethodId.RAW_BOOT_PARAMS,
                bootParamHitCount,
            ),
        ),
        SystemPropertiesMethodResult(
            label = SystemPropertiesMethodId.BUILD_CONSTANTS.canonicalLabel,
            summary = when {
                buildDangerCount > 0 -> "$buildDangerCount danger"
                buildWarningCount > 0 -> "$buildWarningCount warning"
                buildSignals.isNotEmpty() -> "Clean"
                else -> "Unavailable"
            },
            outcome = when {
                buildDangerCount > 0 -> SystemPropertiesMethodOutcome.DANGER
                buildWarningCount > 0 -> SystemPropertiesMethodOutcome.WARNING
                buildSignals.isNotEmpty() -> SystemPropertiesMethodOutcome.CLEAN
                else -> SystemPropertiesMethodOutcome.SUPPORT
            },
            detail = "Build.TYPE, Build.TAGS, and Build.FINGERPRINT checks.",
            semantics = SystemPropertiesMethodSemantics.BuildConstants(
                dangerCount = buildDangerCount,
                warningCount = buildWarningCount,
                signalCount = buildSignals.size,
            ),
        ),
        SystemPropertiesMethodResult(
            label = SystemPropertiesMethodId.SOURCE_CONSISTENCY.canonicalLabel,
            summary = when {
                sourceDangerCount > 0 -> "$sourceDangerCount danger"
                sourceSignals.isNotEmpty() -> "${sourceSignals.size} mismatch(es)"
                else -> "Aligned"
            },
            outcome = when {
                sourceDangerCount > 0 -> SystemPropertiesMethodOutcome.DANGER
                sourceSignals.isNotEmpty() -> SystemPropertiesMethodOutcome.WARNING
                nativeHitCount > 0 || reflectionHitCount > 0 || getpropHitCount > 0 -> SystemPropertiesMethodOutcome.CLEAN
                else -> SystemPropertiesMethodOutcome.SUPPORT
            },
            detail = "Cross-source comparison across reflection, getprop, JVM, and native libc reads.",
            semantics = SystemPropertiesMethodSemantics.SourceConsistency(
                dangerCount = sourceDangerCount,
                signalCount = sourceSignals.size,
                anyReadSource = nativeHitCount > 0 || reflectionHitCount > 0 || getpropHitCount > 0,
            ),
        ),
        SystemPropertiesMethodResult(
            label = SystemPropertiesMethodId.CROSS_CHECK_RULES.canonicalLabel,
            summary = when {
                consistencyDangerCount > 0 -> "$consistencyDangerCount danger"
                consistencySignals.isNotEmpty() -> "${consistencySignals.size} warning(s)"
                else -> "Aligned"
            },
            outcome = when {
                consistencyDangerCount > 0 -> SystemPropertiesMethodOutcome.DANGER
                consistencySignals.isNotEmpty() -> SystemPropertiesMethodOutcome.WARNING
                else -> SystemPropertiesMethodOutcome.CLEAN
            },
            detail = "Fingerprint-tail, raw-boot, and lock-state coherence checks.",
            semantics = SystemPropertiesMethodSemantics.CrossCheckRules(
                dangerCount = consistencyDangerCount,
                signalCount = consistencySignals.size,
            ),
        ),
        buildPropAreaMethod(
            propAreaAvailable = propAreaAvailable,
            propAreaContextCount = propAreaContextCount,
            propAreaHoleCount = propAreaHoleCount,
            propAreaParseFailures = propAreaParseFailures,
            propAreaOverlapContexts = propAreaOverlapContexts,
            propAreaSignals = propAreaSignals,
        ),
        SystemPropertiesMethodResult(
            label = SystemPropertiesMethodId.PROPERTY_CATALOG.canonicalLabel,
            summary = "$observedRuleCount / ${SystemPropertiesCatalog.rules.size} observed",
            outcome = when {
                ruleSignals.any { it.severity == SystemPropertySeverity.DANGER } -> SystemPropertiesMethodOutcome.DANGER
                ruleSignals.any { it.severity == SystemPropertySeverity.WARNING } -> SystemPropertiesMethodOutcome.WARNING
                observedRuleCount > 0 || infoSignals.isNotEmpty() -> SystemPropertiesMethodOutcome.CLEAN
                else -> SystemPropertiesMethodOutcome.SUPPORT
            },
            detail = "Security rule matches plus ${infoSignals.size} info-only properties.",
            semantics = SystemPropertiesMethodSemantics.PropertyCatalog(
                observedCount = observedRuleCount,
                totalCount = SystemPropertiesCatalog.rules.size,
                infoCount = infoSignals.size,
                hasDanger = ruleSignals.any { it.severity == SystemPropertySeverity.DANGER },
                hasWarning = ruleSignals.any { it.severity == SystemPropertySeverity.WARNING },
                anyObservedOrInfo = observedRuleCount > 0 || infoSignals.isNotEmpty(),
            ),
        ),
    )
}

internal fun buildPropAreaMethod(
    propAreaAvailable: Boolean,
    propAreaContextCount: Int,
    propAreaHoleCount: Int,
    propAreaSignals: List<SystemPropertySignal>,
    propAreaParseFailures: Int = 0,
    propAreaOverlapContexts: List<String> = emptyList(),
): SystemPropertiesMethodResult {
    return SystemPropertiesMethodResult(
        label = SystemPropertiesMethodId.PROP_AREA_LAYOUT.canonicalLabel,
        summary = when {
            propAreaHoleCount > 0 -> "$propAreaHoleCount hole(s)"
            propAreaSignals.isNotEmpty() -> "Review observations"
            propAreaOverlapContexts.isNotEmpty() -> "Allocation overlap (810)"
            !propAreaAvailable -> "Unavailable"
            propAreaParseFailures > 0 -> "Partial coverage"
            else -> "Clean"
        },
        outcome = when {
            propAreaSignals.any { it.severity == SystemPropertySeverity.DANGER } -> SystemPropertiesMethodOutcome.DANGER
            propAreaSignals.isNotEmpty() -> SystemPropertiesMethodOutcome.WARNING
            propAreaOverlapContexts.isNotEmpty() -> SystemPropertiesMethodOutcome.ERROR
            propAreaParseFailures > 0 -> SystemPropertiesMethodOutcome.SUPPORT
            propAreaAvailable -> SystemPropertiesMethodOutcome.CLEAN
            else -> SystemPropertiesMethodOutcome.SUPPORT
        },
        detail = buildString {
            if (propAreaAvailable) {
                append("Raw /dev/__properties__ layout scan across $propAreaContextCount area(s); $propAreaParseFailures readable area(s) not validated.")
            } else {
                append("Raw /dev/__properties__ layout scan unavailable.")
            }
            if (propAreaOverlapContexts.isNotEmpty()) {
                append("\nOverlapping or repeated allocations (810): ")
                append(propAreaOverlapContexts.joinToString())
            }
        },
        semantics = SystemPropertiesMethodSemantics.PropAreaLayout(
            available = propAreaAvailable,
            contextCount = propAreaContextCount,
            holeCount = propAreaHoleCount,
            parseFailures = propAreaParseFailures,
            reviewCount = propAreaSignals.size,
            overlapContexts = propAreaOverlapContexts,
            hasDanger = propAreaSignals.any { it.severity == SystemPropertySeverity.DANGER },
        ),
    )
}
