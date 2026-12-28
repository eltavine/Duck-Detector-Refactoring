/*
 * Copyright 2026 Duck Apps Contributor
 * SPDX-License-Identifier: Apache-2.0
 */

package com.eltavine.duckdetector.features.systemproperties.data.repository

import android.os.Build
import android.os.Process
import com.eltavine.duckdetector.capability.systemproperties.data.readBuildFields
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertiesNativeSnapshot
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertyCategory
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySeverity
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import com.eltavine.duckdetector.features.systemproperties.data.rules.BuildPropertyRule
import com.eltavine.duckdetector.features.systemproperties.data.rules.buildPropertyRules
import com.eltavine.duckdetector.features.systemproperties.data.rules.expectedValue
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildComparisonEvidence
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildPropertyEvidence
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodOutcome
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodResult
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodSemantics
import com.eltavine.duckdetector.features.systemproperties.domain.canonicalDetail

internal class BuildPropertyConsistencyProbe(
    private val rules: List<BuildPropertyRule> = buildPropertyRules(Build.VERSION.SDK_INT, Process.is64Bit()),
    private val readOverrideState: () -> Result<Boolean> = ::readBuildPropertyOverrideState,
    private val readFields: (Collection<String>) -> Map<String, Result<String?>> = ::readBuildFields,
) {
    val propertyNames: List<String> = rules.flatMap { it.properties }.distinct()

    fun inspect(snapshot: SystemPropertiesNativeSnapshot): BuildPropertyConsistencyResult {
        val overridesActive = readOverrideState().getOrNull()
        val fields = readFields(rules.map { it.field })
        val mapped = snapshot.rawPropertyReads.associateBy { it.property }
        fun libcValue(property: String): String? {
            val paired = mapped[property]
            // Preserve a missing paired lookup instead of replacing it with an older sample
            return if (paired != null) paired.libcValue else snapshot.libcProperties[property]
        }

        val unsupported = rules.filter { it.optional && it.field !in fields }.map { it.field }
        val comparisons = rules.filterNot { it.field in unsupported }.map { rule ->
            val buildValue = fields[rule.field]?.getOrNull()
            val explicitLibc = libcValue(rule.property)
            val explicitMapped = mapped[rule.property]?.areaValue
            // No native observation is not proof that an attestation property is unset
            val useFallback = rule.fallbackProperty != null &&
                (explicitLibc != null || explicitMapped != null) &&
                listOfNotNull(explicitLibc, explicitMapped).all { it.isEmpty() || it == "unknown" }
            val property = if (useFallback) requireNotNull(rule.fallbackProperty) else rule.property
            val usedProperties = linkedSetOf<String>()
            val libcExpected = rule.expectedValue { key ->
                usedProperties += key
                val value = libcValue(key)
                // An unpaired empty libc read can mean a denied property, not an unset property
                if (key in mapped) value else value?.takeIf { it.isNotEmpty() }
            }
            val mappedExpected = rule.expectedValue { key ->
                usedProperties += key
                mapped[key]?.areaValue
            }
            // Android 14 r1 can return unknown for a set attestation property (Build.java:1554-1558)
            // Keep only this case incomplete while retaining native comparisons
            val legacyUnknown = rule.allowUnknownAttestation && !useFallback && buildValue == "unknown"
            // Zygote's override reload uses different conversions and leaves some fields cached
            // AOSP android-16.0.0_r1, com_android_internal_os_Zygote.cpp:1744-1817
            val compareBuild = overridesActive == false && buildValue != null && !legacyUnknown
            val buildMismatch = compareBuild && listOfNotNull(libcExpected, mappedExpected).any { it != buildValue }
            val nativeMismatch = usedProperties.any { key ->
                // A mapped record with null libc means both paired lookups found no property
                mapped[key]?.let { it.areaValue != it.libcValue } == true
            }
            val propertyEvidence = usedProperties.map { key ->
                val read = mapped[key]
                SystemPropertiesBuildPropertyEvidence(
                    key = key,
                    libcValue = libcValue(key),
                    libcPairedMissing = read != null && read.libcValue == null,
                    mappedAreaValue = read?.areaValue,
                    areaProperty = read?.takeIf { it.areaProperty != key }?.areaProperty,
                )
            }
            val evidence = SystemPropertiesBuildComparisonEvidence(
                field = rule.field,
                buildValue = buildValue,
                legacyUnknown = legacyUnknown,
                libcExpected = libcExpected,
                mappedExpected = mappedExpected,
                properties = propertyEvidence,
            )
            BuildPropertyComparison(
                field = rule.field,
                property = property,
                buildMismatch = buildMismatch,
                nativeMismatch = nativeMismatch,
                complete = compareBuild && libcExpected != null && mappedExpected != null,
                detail = evidence.canonicalDetail(),
                evidence = evidence,
            )
        }
        return BuildPropertyConsistencyResult(comparisons, unsupported, overridesActive)
    }
}

internal data class BuildPropertyComparison(
    val field: String,
    val property: String,
    val buildMismatch: Boolean,
    val nativeMismatch: Boolean,
    val complete: Boolean,
    val detail: String,
    val evidence: SystemPropertiesBuildComparisonEvidence,
) {
    val mismatch: Boolean = buildMismatch || nativeMismatch
}

internal data class BuildPropertyConsistencyResult(
    val comparisons: List<BuildPropertyComparison>,
    val unsupportedFields: List<String>,
    val overridesActive: Boolean?,
) {
    val complete: Boolean = comparisons.isNotEmpty() && comparisons.all { it.complete }
    val signals: List<SystemPropertySignal> = comparisons.filter { it.mismatch }.map { comparison ->
        SystemPropertySignal(
            property = "${comparison.property} <> ${comparison.field}",
            description = "Build, libc and mapped property values disagree",
            value = "Mismatch",
            category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
            severity = SystemPropertySeverity.DANGER,
            source = if (comparison.buildMismatch) SystemPropertySource.BUILD else SystemPropertySource.NATIVE_LIBC,
            detail = comparison.detail,
        )
    }
    val method: SystemPropertiesMethodResult = SystemPropertiesMethodResult(
        label = SystemPropertiesMethodId.BUILD_PROPERTY_CONSISTENCY.canonicalLabel,
        summary = when {
            signals.isNotEmpty() -> "${signals.size} mismatch(es)"
            complete -> "${comparisons.size} checked"
            else -> "${comparisons.count { it.complete }} of ${comparisons.size} fully checked"
        },
        outcome = when {
            signals.isNotEmpty() -> SystemPropertiesMethodOutcome.DANGER
            complete -> SystemPropertiesMethodOutcome.CLEAN
            else -> SystemPropertiesMethodOutcome.SUPPORT
        },
        detail = buildString {
            append("Compares each Build field with libc and mapped properties using its framework conversion. ")
            append("Unavailable sources and Android 14 unknown attestation fields leave coverage incomplete.\n\n")
            when (overridesActive) {
                true -> append("System property overrides are active. Build comparisons are skipped because zygote ")
                    .append("reloads fields with different rules; native comparisons remain active.\n\n")
                null -> append("System property override state is unavailable. Build comparisons are skipped; ")
                    .append("native comparisons remain active.\n\n")
                false -> Unit
            }
            append(comparisons.joinToString("\n\n") { it.detail })
            if (unsupportedFields.isNotEmpty()) {
                append("\n\nFields not present on this system: ${unsupportedFields.joinToString()}")
            }
        },
        semantics = SystemPropertiesMethodSemantics.BuildPropertyConsistency(
            comparisons = comparisons.map { it.evidence },
            unsupportedFields = unsupportedFields,
            overridesActive = overridesActive,
            mismatchCount = signals.size,
            completeCount = comparisons.count { it.complete },
        ),
    )
}
