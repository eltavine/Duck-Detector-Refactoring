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

import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertyCategory
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySeverity
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics as SharedSemantics
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.features.systemproperties.domain.PropertyAreaMtime
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildComparisonEvidence
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildConstantId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildPropertyEvidence
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesInfoLabel
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodOutcome
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodResult
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodSemantics
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesReport
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesRuleId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesSignalSemantics
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesTypedEvidence
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Shared builders for the copy reachability test; not a reflective scan. */
internal fun allStateReport(): SystemPropertiesReport {
        val sources = SystemPropertySource.entries
        val propertySignals = mutableListOf<com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal>()
        val propertyEvidence = mutableListOf<com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesSignalEvidence>()
        val infoSignals = mutableListOf<com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal>()
        val infoEvidence = mutableListOf<com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesSignalEvidence>()
        val propAreaSignals = mutableListOf<com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal>()
        val propAreaEvidence = mutableListOf<com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesSignalEvidence>()

        fun addProperty(
            signal: com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal,
            semantics: SystemPropertiesSignalSemantics,
        ) {
            propertySignals += signal
            propertyEvidence += testEvidence(signal, semantics)
        }

        for (rule in SystemPropertiesRuleId.entries) {
            val ordinal = rule.ordinal
            val source = sources[ordinal % sources.size]
            val expected = if (ordinal % 4 == 1 || ordinal % 4 == 2) "expected-$ordinal" else null
            val cross = if (ordinal % 4 == 2 || ordinal % 4 == 3) 2 else 1
            val signal = testSignal(
                property = rule.property,
                description = rule.canonicalDescription,
                value = "rule-value-$ordinal",
                category = SystemPropertyCategory.SECURITY_CORE,
                severity = when (ordinal) {
                    0 -> SystemPropertySeverity.DANGER
                    1 -> SystemPropertySeverity.WARNING
                    else -> SystemPropertySeverity.SAFE
                },
                source = source,
                detail = "canonical-rule-detail-$ordinal",
                semantics = SharedSemantics.Literal,
            )
            addProperty(
                signal,
                SystemPropertiesSignalSemantics.Rule(rule, source, expected, cross),
            )
        }

        for (label in SystemPropertiesInfoLabel.entries) {
            val ordinal = label.ordinal
            val signal = testSignal(
                property = label.property,
                description = label.canonicalLabel,
                value = "info-value-$ordinal",
                category = SystemPropertyCategory.DEVICE_INFO,
                severity = SystemPropertySeverity.NEUTRAL,
                source = sources[ordinal % sources.size],
                semantics = SharedSemantics.Literal,
            )
            infoSignals += signal
            infoEvidence += testEvidence(signal, SystemPropertiesSignalSemantics.Info(label.property, label))

            val nested = testSignal(
                property = label.property,
                description = label.canonicalLabel,
                value = "nested-$ordinal",
                category = SystemPropertyCategory.DEVICE_INFO,
                severity = SystemPropertySeverity.NEUTRAL,
                source = sources[ordinal % sources.size],
            )
            infoSignals += nested
            infoEvidence += testEvidence(nested, SystemPropertiesSignalSemantics.Info(label.property, label))
        }
        val rawInfo = testSignal(
            property = "raw.info",
            description = "Raw info description",
            value = "raw-info-value",
            category = SystemPropertyCategory.DEVICE_INFO,
            severity = SystemPropertySeverity.NEUTRAL,
            source = SystemPropertySource.BUILD,
            detail = "raw-info-detail",
        )
        infoSignals += rawInfo
        infoEvidence += testEvidence(rawInfo, SystemPropertiesSignalSemantics.Literal)
        infoSignals += rawInfo.copy(property = "raw.info.untyped", description = "raw info no evidence")

        for (constant in SystemPropertiesBuildConstantId.entries) {
            val signal = testSignal(
                property = "build.${constant.name}",
                description = constant.canonicalDescription,
                value = "constant-${constant.ordinal}",
                category = SystemPropertyCategory.BUILD_PROFILE,
                severity = SystemPropertySeverity.SAFE,
                source = SystemPropertySource.BUILD,
            )
            addProperty(
                signal,
                SystemPropertiesSignalSemantics.BuildConstant(
                    constant,
                    matchedPattern = if (constant == SystemPropertiesBuildConstantId.BUILD_FINGERPRINT) ".*test-keys.*" else null,
                ),
            )
        }

        val adbStates = listOf(
            "1" to "1",
            "1" to "0",
            "0" to "1",
            "unexpected" to "1",
        )
        adbStates.forEachIndexed { index, (adbRoot, debuggable) ->
            val signal = testSignal(
                property = "service.adb.root",
                description = "ADB root request",
                value = adbRoot,
                category = SystemPropertyCategory.ROOT_RUNTIME,
                severity = if (index == 0) SystemPropertySeverity.WARNING else SystemPropertySeverity.SAFE,
                source = SystemPropertySource.REFLECTION,
            )
            addProperty(signal, SystemPropertiesSignalSemantics.AdbRoot(adbRoot, debuggable))
        }

        val shared = listOf(
            Triple(
                SystemPropertyCategory.PROPERTY_CONSISTENCY,
                SystemPropertySeverity.DANGER,
                SharedSemantics.VerifiedBootCoherence("orange", "0", "unlocked"),
            ),
            Triple(
                SystemPropertyCategory.PROPERTY_CONSISTENCY,
                SystemPropertySeverity.SAFE,
                SharedSemantics.BuildProfileCoherence("user", "1"),
            ),
            Triple(
                SystemPropertyCategory.PROPERTY_CONSISTENCY,
                SystemPropertySeverity.SAFE,
                SharedSemantics.PartitionVerificationCoherence("green", listOf("partition.system.verified"), emptyList()),
            ),
            Triple(
                SystemPropertyCategory.PROPERTY_CONSISTENCY,
                SystemPropertySeverity.SAFE,
                SharedSemantics.PartitionVerificationCoherence("yellow", emptyList(), listOf("partition.vendor.verified")),
            ),
            Triple(
                SystemPropertyCategory.SOURCE_CONSISTENCY,
                SystemPropertySeverity.DANGER,
                SharedSemantics.SourceMismatch(
                    "ro.build.type",
                    listOf(
                        SharedSemantics.SourceMismatch.SourceObservation(SystemPropertySource.REFLECTION, "user"),
                        SharedSemantics.SourceMismatch.SourceObservation(SystemPropertySource.GETPROP, "userdebug"),
                    ),
                ),
            ),
            Triple(
                SystemPropertyCategory.PROPERTY_CONSISTENCY,
                SystemPropertySeverity.WARNING,
                SharedSemantics.FrameworkConstantDrift("ro.build.type", "user", "Build.TYPE", "userdebug"),
            ),
            Triple(
                SystemPropertyCategory.PROPERTY_CONSISTENCY,
                SystemPropertySeverity.WARNING,
                SharedSemantics.BuildTypeFingerprintTail("userdebug", "user"),
            ),
            Triple(
                SystemPropertyCategory.PROPERTY_CONSISTENCY,
                SystemPropertySeverity.WARNING,
                SharedSemantics.BuildTagsFingerprintTail("test-keys", "release-keys"),
            ),
            Triple(
                SystemPropertyCategory.PROPERTY_CONSISTENCY,
                SystemPropertySeverity.WARNING,
                SharedSemantics.PropertyBuildTypeFingerprintTail("userdebug", "user"),
            ),
            Triple(
                SystemPropertyCategory.PROPERTY_CONSISTENCY,
                SystemPropertySeverity.WARNING,
                SharedSemantics.PropertyBuildTagsFingerprintTail("test-keys", "release-keys"),
            ),
            Triple(
                SystemPropertyCategory.VERIFIED_BOOT,
                SystemPropertySeverity.WARNING,
                SharedSemantics.RawBootParameterMismatch(
                    "ro.boot.verifiedbootstate", "green", SystemPropertySource.GETPROP, "orange",
                    SystemPropertySource.CMDLINE,
                ),
            ),
            Triple(
                SystemPropertyCategory.VERIFIED_BOOT,
                SystemPropertySeverity.WARNING,
                SharedSemantics.RawBootParameterMismatch(
                    "ro.boot.verifiedbootstate", "green", SystemPropertySource.JVM, "orange",
                    SystemPropertySource.BOOTCONFIG,
                ),
            ),
        )
        shared.forEachIndexed { index, (category, severity, semantics) ->
            val signal = testSignal(
                property = "shared.$index",
                description = "shared canonical description $index",
                value = "shared-value-$index",
                category = category,
                severity = severity,
                source = when (semantics) {
                    is SharedSemantics.SourceMismatch -> SystemPropertySource.REFLECTION
                    else -> SystemPropertySource.BUILD
                },
                detail = "shared canonical detail $index",
            )
            addProperty(signal, SystemPropertiesSignalSemantics.Shared(semantics))
        }

        val evidence = SystemPropertiesBuildComparisonEvidence(
            field = "Build.TYPE",
            buildValue = "userdebug",
            legacyUnknown = true,
            libcExpected = "user",
            mappedExpected = null,
            properties = listOf(
                SystemPropertiesBuildPropertyEvidence(
                    key = "ro.build.type", libcValue = "user", libcPairedMissing = false,
                    mappedAreaValue = "user", areaProperty = "ro.build.type",
                ),
                SystemPropertiesBuildPropertyEvidence(
                    key = "ro.build.tags", libcValue = null, libcPairedMissing = true,
                    mappedAreaValue = "release-keys", areaProperty = "ro.build.tags.alias",
                ),
            ),
        )
        val mappedOne = testSignal(
            property = "ro.mapped [prop area]",
            description = "Mapped property value differs from libc",
            value = "Mismatch",
            category = SystemPropertyCategory.BUILD_PROFILE,
            severity = SystemPropertySeverity.DANGER,
            source = SystemPropertySource.NATIVE_LIBC,
        )
        addProperty(
            mappedOne,
            SystemPropertiesSignalSemantics.MappedProperty("ro.mapped", "ctx.mapped", null, "area-value", "libc-value"),
        )
        val mappedTwo = mappedOne.copy(severity = SystemPropertySeverity.WARNING)
        addProperty(
            mappedTwo,
            SystemPropertiesSignalSemantics.MappedProperty("ro.mapped", "ctx.mapped", "ro.mapped.alias", "area-value", null),
        )
        val buildMismatch = testSignal(
            property = "ro.build.type <> Build.TYPE",
            description = "Build, libc and mapped property values disagree",
            value = "Mismatch",
            category = SystemPropertyCategory.BUILD_PROFILE,
            severity = SystemPropertySeverity.DANGER,
            source = SystemPropertySource.BUILD,
        )
        addProperty(buildMismatch, SystemPropertiesSignalSemantics.BuildMismatch("ro.build.type", evidence))

        val literal = testSignal(
            property = "raw.literal",
            description = "raw literal description",
            value = "raw literal value",
            detail = "raw literal detail",
            severity = SystemPropertySeverity.NEUTRAL,
        )
        addProperty(literal, SystemPropertiesSignalSemantics.Literal)
        propertySignals += literal.copy(property = "raw.untyped", detail = null)

        val holes = listOf(
            Triple("u:object_r:shell_prop:s0", 2 to null as String?, SystemPropertySeverity.DANGER),
            Triple("ctx.metadata", 0 to "raw metadata finding", SystemPropertySeverity.WARNING),
            Triple("ctx.blank", 1 to "   ", SystemPropertySeverity.SAFE),
        )
        holes.forEachIndexed { index, (context, hole, severity) ->
            val (count, rawFinding) = hole
            val signal = testSignal(
                property = "prop_area.$index",
                description = "property area canonical description",
                value = "$count hole(s)",
                category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
                severity = severity,
                source = SystemPropertySource.NATIVE_LIBC,
            )
            propAreaSignals += signal
            propAreaEvidence += testEvidence(
                signal,
                SystemPropertiesSignalSemantics.PropArea(context, count, rawFinding),
            )
        }

        return readyReport(
            propertySignals = propertySignals,
            propAreaSignals = propAreaSignals,
            infoSignals = infoSignals,
            methods = allMethods(evidence),
            evidence = SystemPropertiesTypedEvidence(propertyEvidence, propAreaEvidence, infoEvidence),
        ).copy(
            checkedRuleCount = 42,
            observedRuleCount = 37,
            infoPropertyCount = SystemPropertiesInfoLabel.entries.size,
            reflectionHitCount = 11,
            getpropHitCount = 9,
            jvmHitCount = 3,
            nativeHitCount = 8,
            bootParamHitCount = 4,
            buildSignalCount = 5,
            propAreaContextCount = 6,
            propAreaHoleCount = 2,
            propAreaParseFailures = 1,
            propAreaOverlapContexts = listOf("ctx.overlap"),
            propertyAreaMtimes = listOf(
                PropertyAreaMtime.Recorded("ctx.recorded", 1_700_000_000, 123),
                PropertyAreaMtime.Recorded("ctx.overflow", Long.MAX_VALUE, 0),
                PropertyAreaMtime.StatFailed("ctx.stat", "EACCES"),
                PropertyAreaMtime.NotRegularFile("ctx.regular"),
            ),
        )
    }

private fun allMethods(evidence: SystemPropertiesBuildComparisonEvidence): List<SystemPropertiesMethodResult> {
        fun method(id: SystemPropertiesMethodId, semantics: SystemPropertiesMethodSemantics?, outcome: SystemPropertiesMethodOutcome = SystemPropertiesMethodOutcome.CLEAN) =
            SystemPropertiesMethodResult(
                label = id.canonicalLabel,
                summary = "canonical summary for ${id.name}",
                outcome = outcome,
                detail = "canonical detail for ${id.name}",
                semantics = semantics,
            )

        return listOf(
            method(SystemPropertiesMethodId.REFLECTION_API, SystemPropertiesMethodSemantics.HitCount(SystemPropertiesMethodId.REFLECTION_API, 4)),
            method(SystemPropertiesMethodId.GETPROP_SNAPSHOT, SystemPropertiesMethodSemantics.HitCount(SystemPropertiesMethodId.GETPROP_SNAPSHOT, 0), SystemPropertiesMethodOutcome.SUPPORT),
            method(SystemPropertiesMethodId.JVM_PROPERTY_FALLBACK, SystemPropertiesMethodSemantics.HitCount(SystemPropertiesMethodId.JVM_PROPERTY_FALLBACK, 1)),
            method(SystemPropertiesMethodId.JVM_PROPERTY_FALLBACK, SystemPropertiesMethodSemantics.HitCount(SystemPropertiesMethodId.JVM_PROPERTY_FALLBACK, 0)),
            method(SystemPropertiesMethodId.NATIVE_LIBC, SystemPropertiesMethodSemantics.HitCount(SystemPropertiesMethodId.NATIVE_LIBC, 0), SystemPropertiesMethodOutcome.SUPPORT),
            method(SystemPropertiesMethodId.RAW_BOOT_PARAMS, SystemPropertiesMethodSemantics.HitCount(SystemPropertiesMethodId.RAW_BOOT_PARAMS, 2)),
            method(SystemPropertiesMethodId.BUILD_CONSTANTS, SystemPropertiesMethodSemantics.BuildConstants(1, 0, 3)),
            method(SystemPropertiesMethodId.BUILD_CONSTANTS, SystemPropertiesMethodSemantics.BuildConstants(0, 1, 3)),
            method(SystemPropertiesMethodId.BUILD_CONSTANTS, SystemPropertiesMethodSemantics.BuildConstants(0, 0, 3)),
            method(SystemPropertiesMethodId.BUILD_CONSTANTS, SystemPropertiesMethodSemantics.BuildConstants(0, 0, 0), SystemPropertiesMethodOutcome.SUPPORT),
            method(SystemPropertiesMethodId.SOURCE_CONSISTENCY, SystemPropertiesMethodSemantics.SourceConsistency(1, 1, true)),
            method(SystemPropertiesMethodId.SOURCE_CONSISTENCY, SystemPropertiesMethodSemantics.SourceConsistency(0, 2, true)),
            method(SystemPropertiesMethodId.SOURCE_CONSISTENCY, SystemPropertiesMethodSemantics.SourceConsistency(0, 0, false)),
            method(SystemPropertiesMethodId.CROSS_CHECK_RULES, SystemPropertiesMethodSemantics.CrossCheckRules(1, 1)),
            method(SystemPropertiesMethodId.CROSS_CHECK_RULES, SystemPropertiesMethodSemantics.CrossCheckRules(0, 2)),
            method(SystemPropertiesMethodId.CROSS_CHECK_RULES, SystemPropertiesMethodSemantics.CrossCheckRules(0, 0)),
            method(SystemPropertiesMethodId.PROP_AREA_LAYOUT, SystemPropertiesMethodSemantics.PropAreaLayout(true, 4, 2, 0, 0, emptyList(), true)),
            method(SystemPropertiesMethodId.PROP_AREA_LAYOUT, SystemPropertiesMethodSemantics.PropAreaLayout(true, 4, 0, 0, 2, emptyList(), false)),
            method(SystemPropertiesMethodId.PROP_AREA_LAYOUT, SystemPropertiesMethodSemantics.PropAreaLayout(true, 4, 0, 0, 0, listOf("ctx.overlap"), false)),
            method(SystemPropertiesMethodId.PROP_AREA_LAYOUT, SystemPropertiesMethodSemantics.PropAreaLayout(false, 0, 0, 0, 0, emptyList(), false)),
            method(SystemPropertiesMethodId.PROP_AREA_LAYOUT, SystemPropertiesMethodSemantics.PropAreaLayout(true, 4, 0, 1, 0, emptyList(), false)),
            method(SystemPropertiesMethodId.PROP_AREA_LAYOUT, SystemPropertiesMethodSemantics.PropAreaLayout(true, 4, 0, 0, 0, emptyList(), false)),
            method(SystemPropertiesMethodId.PROPERTY_CATALOG, SystemPropertiesMethodSemantics.PropertyCatalog(3, 5, 2, false, false, true)),
            method(SystemPropertiesMethodId.PROPERTY_CATALOG, SystemPropertiesMethodSemantics.PropertyCatalog(0, 5, 2, false, false, false)),
            method(SystemPropertiesMethodId.MAPPED_PROPERTY_VALUES, SystemPropertiesMethodSemantics.MappedPropertyValues(2, 5, 3)),
            method(SystemPropertiesMethodId.MAPPED_PROPERTY_VALUES, SystemPropertiesMethodSemantics.MappedPropertyValues(0, 5, 3)),
            method(SystemPropertiesMethodId.MAPPED_PROPERTY_VALUES, SystemPropertiesMethodSemantics.MappedPropertyValues(0, 0, 0), SystemPropertiesMethodOutcome.SUPPORT),
            method(SystemPropertiesMethodId.BUILD_PROPERTY_CONSISTENCY, SystemPropertiesMethodSemantics.BuildPropertyConsistency(listOf(evidence), emptyList(), true, 1, 0)),
            method(SystemPropertiesMethodId.BUILD_PROPERTY_CONSISTENCY, SystemPropertiesMethodSemantics.BuildPropertyConsistency(listOf(evidence), emptyList(), false, 0, 1)),
            method(SystemPropertiesMethodId.BUILD_PROPERTY_CONSISTENCY, SystemPropertiesMethodSemantics.BuildPropertyConsistency(listOf(evidence), listOf("Build.MISSING"), null, 0, 0)),
        )
    }
