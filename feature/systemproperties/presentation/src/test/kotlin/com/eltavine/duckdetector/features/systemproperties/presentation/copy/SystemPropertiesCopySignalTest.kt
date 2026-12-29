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
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignalSemantics
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.systemproperties.domain.PropertyAreaMtime
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildComparisonEvidence
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesBuildPropertyEvidence
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesInfoLabel
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodOutcome
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodResult
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodSemantics
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesRuleId
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesSignalSemantics
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesStage
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesTypedEvidence
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyKey as Key
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemPropertiesCopySignalTest {
    private val mapper = SystemPropertiesCardCopyMapper()

    @Test
    fun explicitLiteralAndAbsentEvidenceKeepCanonicalRowsVerbatim() {
        val longValue = "12345678901234567890"
        val rawSignal = testSignal(
            property = "ro.raw.property",
            description = "raw producer description",
            value = longValue,
            category = SystemPropertyCategory.BUILD_PROFILE,
            severity = SystemPropertySeverity.WARNING,
            source = SystemPropertySource.BUILD,
            detail = "raw external detail",
        )
        val literalReport = readyReport(
            propertySignals = listOf(rawSignal),
            evidence = SystemPropertiesTypedEvidence(
                propertySignals = listOf(testEvidence(rawSignal, SystemPropertiesSignalSemantics.Literal)),
            ),
        )
        val literalRow = mapper.map(literalReport).buildRows.single()
        literalRow.label.asLiteral("ro.raw.property")
        literalRow.value.asLiteral("12345678901234567…")
        literalRow.detail.asLiteral(
            "raw producer description\nSource: Build constant\nObserved: $longValue\nraw external detail",
        )
        assertEquals(DetectionSeverity.WARNING, literalRow.status.severity)

        val infoSignal = testSignal(
            property = "ro.product.model",
            description = "Unmapped raw info description",
            value = longValue,
            source = SystemPropertySource.GETPROP,
        )
        val fallbackReport = readyReport(infoSignals = listOf(infoSignal))
        val fallbackRow = mapper.map(fallbackReport).infoRows.single()
        fallbackRow.label.asLiteral("Unmapped raw info description")
        fallbackRow.value.asLiteral("12345678901234567…")
        fallbackRow.detail.asLiteral(
            "ro.product.model\nSource: getprop\n$longValue",
        )
        assertEquals(DetectionSeverity.INFO, fallbackRow.status.severity)
        assertEquals(InfoKind.SUPPORT, fallbackRow.status.infoKind)
    }

    @Test
    fun typedRuleAdbRootAndInfoRowsUseParametersAsRawArguments() {
        val longValue = "12345678901234567890"
        val ruleSignal = testSignal(
            property = "ro.secure",
            value = "0",
            category = SystemPropertyCategory.SECURITY_CORE,
            severity = SystemPropertySeverity.WARNING,
            source = SystemPropertySource.JVM,
        )
        val ruleCopy = mapper.map(
            readyReport(
                propertySignals = listOf(ruleSignal),
                evidence = SystemPropertiesTypedEvidence(
                    propertySignals = listOf(
                        testEvidence(
                            ruleSignal,
                            SystemPropertiesSignalSemantics.Rule(
                                ruleId = SystemPropertiesRuleId.ADB_ROOT_ACCESS_CONTROL,
                                source = SystemPropertySource.JVM,
                                expectedSafeValue = "1",
                                crossCheckSourceCount = 2,
                            ),
                        ),
                    ),
                ),
            ),
        ).coreRows.single()
        ruleCopy.label.asLiteral("ro.secure")
        ruleCopy.value.asLiteral("0")
        ruleCopy.detail.asMessage(Key.LINE_JOIN)
        ruleCopy.detail.keys().let {
            assertTrue(it.containsAll(listOf(
                Key.RULE_DETAIL_EXPECTED_CROSS, Key.RULE_DETAIL_BASE, Key.RULE_ADB_ROOT_ACCESS_CONTROL,
                Key.SOURCE_LABEL_JVM, Key.SOURCE_LINE, Key.OBSERVED_LINE,
            )))
        }
        assertEquals(listOf("0", "1"), ruleCopy.detail.rawArgs().distinct())
        val expectedCross = ruleCopy.detail.flatten().filterIsInstance<UiText.Message>()
            .single { it.key == Key.RULE_DETAIL_EXPECTED_CROSS }
        assertEquals(2L, (expectedCross.args[2] as TextArg.Count).value)

        val adbSignal = testSignal(property = "service.adb.root", value = "1", source = SystemPropertySource.REFLECTION)
        val adbCopy = mapper.map(
            readyReport(
                propertySignals = listOf(adbSignal),
                evidence = SystemPropertiesTypedEvidence(
                    propertySignals = listOf(
                        testEvidence(adbSignal, SystemPropertiesSignalSemantics.AdbRoot("1", "0")),
                    ),
                ),
            ),
        ).coreRows.single()
        adbCopy.detail.keys().let {
            assertTrue(it.containsAll(listOf(Key.ADB_DETAIL_ROOT_ONLY, Key.RULE_ADB_ROOT_REQUEST, Key.SOURCE_LABEL_REFLECTION)))
        }
        assertTrue(adbCopy.detail.rawArgs().contains("0"))

        val infoSignal = testSignal(
            property = "ro.build.fingerprint",
            value = longValue,
            source = SystemPropertySource.BUILD,
        )
        val infoCopy = mapper.map(
            readyReport(
                infoSignals = listOf(infoSignal),
                evidence = SystemPropertiesTypedEvidence(
                    infoSignals = listOf(
                        testEvidence(
                            infoSignal,
                            SystemPropertiesSignalSemantics.Info("ro.build.fingerprint", SystemPropertiesInfoLabel.SYSTEM_FINGERPRINT),
                        ),
                    ),
                ),
            ),
        ).infoRows.single()
        infoCopy.label.asMessage(Key.INFO_SYSTEM_FINGERPRINT)
        infoCopy.value.asLiteral("12345678901234567…")
        val detail = infoCopy.detail.asMessage(Key.INFO_DETAIL)
        assertEquals("ro.build.fingerprint", (detail.args[0] as TextArg.Literal).value)
        assertEquals(Key.SOURCE_LABEL_BUILD, ((detail.args[1] as TextArg.Nested).text as UiText.Message).key)
        assertEquals(longValue, (detail.args[2] as TextArg.Literal).value)

        val unlabeled = mapper.map(
            readyReport(
                infoSignals = listOf(infoSignal),
                evidence = SystemPropertiesTypedEvidence(
                    infoSignals = listOf(testEvidence(infoSignal, SystemPropertiesSignalSemantics.Info("ro.build.fingerprint", null))),
                ),
            ),
        ).infoRows.single()
        unlabeled.label.asLiteral("canonical description")
    }

    @Test
    fun sharedCapabilitySignalsRenderFromTypedValues() {
        val bootSignal = testSignal(
            property = "ro.boot.verifiedbootstate",
            value = "Contradiction",
            category = SystemPropertyCategory.VERIFIED_BOOT,
            source = SystemPropertySource.BOOTCONFIG,
            severity = SystemPropertySeverity.DANGER,
        )
        val bootSemantics = SystemPropertySignalSemantics.RawBootParameterMismatch(
            propertyName = "ro.boot.verifiedbootstate",
            propertyValue = "green",
            propertySource = SystemPropertySource.GETPROP,
            bootValue = "orange",
            bootSource = SystemPropertySource.BOOTCONFIG,
        )
        val bootReport = readyReport(
            propertySignals = listOf(bootSignal),
            evidence = SystemPropertiesTypedEvidence(
                propertySignals = listOf(testEvidence(bootSignal, SystemPropertiesSignalSemantics.Shared(bootSemantics))),
            ),
        )
        assertEquals(listOf(bootSignal), bootReport.signals)
        assertEquals(SystemPropertyCategory.VERIFIED_BOOT, bootReport.signals.single().category)
        assertEquals(SystemPropertiesStage.READY, bootReport.stage)
        val bootMapped = mapper.map(bootReport)
        assertTrue("core=${bootMapped.coreRows.size} boot=${bootMapped.bootRows.size} build=${bootMapped.buildRows.size}", bootMapped.bootRows.isNotEmpty())
        val bootCopy = bootMapped.bootRows.single()
        bootCopy.detail.keys().let {
            assertTrue(it.containsAll(listOf(
                Key.SHARED_RAW_BOOT_DESCRIPTION, Key.LINE_JOIN, Key.SOURCE_LINE, Key.OBSERVED_LINE,
                Key.SOURCE_LABEL_GETPROP, Key.SHARED_BOOTCONFIG_LABEL,
            )))
        }
        bootCopy.value.asMessage(Key.VALUE_CONTRADICTION)
        assertTrue(bootCopy.detail.rawArgs().containsAll(listOf("green", "orange")))

        val sourceSignal = testSignal(
            property = "ro.build.type",
            value = "Diverged",
            category = SystemPropertyCategory.SOURCE_CONSISTENCY,
            severity = SystemPropertySeverity.WARNING,
            source = SystemPropertySource.GETPROP,
        )
        val sourceSemantics = SystemPropertySignalSemantics.SourceMismatch(
            propertyName = "ro.build.type",
            observations = listOf(
                SystemPropertySignalSemantics.SourceMismatch.SourceObservation(SystemPropertySource.GETPROP, "green"),
                SystemPropertySignalSemantics.SourceMismatch.SourceObservation(SystemPropertySource.JVM, "red"),
            ),
        )
        val sourceCopy = mapper.map(
            readyReport(
                propertySignals = listOf(sourceSignal),
                evidence = SystemPropertiesTypedEvidence(
                    propertySignals = listOf(testEvidence(sourceSignal, SystemPropertiesSignalSemantics.Shared(sourceSemantics))),
                ),
            ),
        ).sourceRows.single()
        sourceCopy.detail.keys().let {
            assertTrue(it.containsAll(listOf(
                Key.SHARED_SOURCE_MISMATCH_DESCRIPTION, Key.SOURCE_LABEL_GETPROP, Key.SOURCE_LABEL_JVM,
                Key.SHARED_SOURCE_MISMATCH_OBSERVATION,
            )))
        }
        sourceCopy.value.asMessage(Key.VALUE_DIVERGED)
        val observations = sourceCopy.detail.flatten().filterIsInstance<UiText.Message>()
            .filter { it.key == Key.SHARED_SOURCE_MISMATCH_OBSERVATION }
        assertEquals(
            listOf(listOf("green"), listOf("red")),
            observations.map { message -> message.args.filterIsInstance<TextArg.Literal>().map { it.value } },
        )
        assertEquals(
            listOf(Key.SOURCE_LABEL_GETPROP, Key.SOURCE_LABEL_JVM),
            observations.map { ((it.args[0] as TextArg.Nested).text as UiText.Message).key },
        )
    }

    @Test
    fun mappedAndBuildMismatchRowsEmbedRawEvidenceValues() {
        val mappedSignal = testSignal(
            property = "ro.build.type [prop area]",
            value = "Mismatch",
            category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
            severity = SystemPropertySeverity.DANGER,
            source = SystemPropertySource.NATIVE_LIBC,
        )
        val mappedSemantics = SystemPropertiesSignalSemantics.MappedProperty(
            propertyName = "ro.build.type",
            context = "u:object_r:build_prop:s0",
            areaProperty = "ro.build.type",
            areaValue = "userdebug",
            libcValue = "user",
        )
        val mappedCopy = mapper.map(
            readyReport(
                propertySignals = listOf(mappedSignal),
                evidence = SystemPropertiesTypedEvidence(
                    propertySignals = listOf(testEvidence(mappedSignal, mappedSemantics)),
                ),
            ),
        ).consistencyRows.single()
        mappedCopy.label.asLiteral("ro.build.type [prop area]")
        mappedCopy.value.asMessage(Key.VALUE_MISMATCH)
        mappedCopy.detail.keys().let {
            assertTrue(it.containsAll(listOf(
                Key.MAPPED_DESCRIPTION, Key.MAPPED_AREA_LINE, Key.MAPPED_AREA_PROPERTY,
                Key.MAPPED_LIBC_LINE, Key.SOURCE_LABEL_NATIVE_LIBC,
            )))
        }
        assertTrue(mappedCopy.detail.rawArgs().containsAll(listOf("u:object_r:build_prop:s0", "userdebug", "\"user\"")))

        val missingLibc = mapper.map(
            readyReport(
                propertySignals = listOf(mappedSignal),
                evidence = SystemPropertiesTypedEvidence(
                    propertySignals = listOf(testEvidence(mappedSignal, mappedSemantics.copy(libcValue = null))),
                ),
            ),
        ).consistencyRows.single()
        assertTrue(missingLibc.detail.keys().contains(Key.MAPPED_LIBC_MISSING))

        val buildSignal = testSignal(
            property = "ro.build.type <> Build.TYPE",
            value = "Mismatch",
            category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
            severity = SystemPropertySeverity.DANGER,
            source = SystemPropertySource.BUILD,
        )
        val buildEvidence = SystemPropertiesBuildComparisonEvidence(
            field = "Build.TYPE",
            buildValue = null,
            legacyUnknown = true,
            libcExpected = "user",
            mappedExpected = null,
            properties = listOf(
                SystemPropertiesBuildPropertyEvidence(
                    key = "ro.build.type",
                    libcValue = "user",
                    libcPairedMissing = false,
                    mappedAreaValue = "userdebug",
                    areaProperty = "ro.build.type.alt",
                ),
                SystemPropertiesBuildPropertyEvidence(
                    key = "ro.build.tags",
                    libcValue = null,
                    libcPairedMissing = true,
                    mappedAreaValue = null,
                    areaProperty = "ro.build.tags",
                ),
            ),
        )
        val buildCopy = mapper.map(
            readyReport(
                propertySignals = listOf(buildSignal),
                evidence = SystemPropertiesTypedEvidence(
                    propertySignals = listOf(
                        testEvidence(buildSignal, SystemPropertiesSignalSemantics.BuildMismatch("ro.build.type", buildEvidence)),
                    ),
                ),
            ),
        ).consistencyRows.single()
        buildCopy.value.asMessage(Key.VALUE_MISMATCH)
        buildCopy.detail.keys().let { keys ->
            assertTrue(keys.containsAll(listOf(
                Key.BUILD_MISMATCH_DESCRIPTION, Key.BUILD_MISMATCH_FIELD, Key.BUILD_MISMATCH_UNKNOWN,
                Key.BUILD_MISMATCH_LIBC, Key.BUILD_MISMATCH_MAPPED, Key.BUILD_MISMATCH_USED_PROPERTY,
                Key.MAPPED_AREA_PROPERTY,
            )))
            assertEquals(2, keys.count { it == Key.BUILD_MISMATCH_USED_PROPERTY })
            assertEquals(1, keys.count { it == Key.MAPPED_AREA_PROPERTY })
            assertEquals(3, keys.count { it == Key.VALUE_MARKER_UNAVAILABLE })
            assertEquals(1, keys.count { it == Key.VALUE_MARKER_MISSING })
        }
        buildCopy.detail.rawArgs().let { rawArgs ->
            assertTrue(rawArgs.containsAll(listOf(
                "Build.TYPE", "\"user\"", "\"userdebug\"", "ro.build.type.alt",
            )))
            assertFalse(rawArgs.contains("<unavailable>"))
            assertFalse(rawArgs.contains("<missing>"))
        }
    }
}
