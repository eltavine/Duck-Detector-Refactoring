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

package com.eltavine.duckdetector.features.customrom.data.repository

import com.eltavine.duckdetector.features.customrom.domain.CustomRomFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodKind
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodOutcome
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodResult
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodSummary
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomPackageVisibility

internal fun buildMethods(
    propertyFindings: List<CustomRomFinding>,
    buildFindings: List<CustomRomFinding>,
    modificationFindings: List<CustomRomModificationFinding>,
    propertyAreaAvailable: Boolean,
    propertyAreaParseFailures: Int,
    propertyAreaOverlapContexts: List<String>,
    packageFindings: List<CustomRomFinding>,
    packageVisibility: CustomRomPackageVisibility,
    serviceFindings: List<CustomRomFinding>,
    listedServiceCount: Int,
    serviceScanAvailable: Boolean,
    reflectionFindings: List<CustomRomFinding>,
    platformFileFindings: List<CustomRomFinding>,
    resourceInjectionFindings: List<CustomRomFinding>,
    recoveryScripts: List<String>,
    policyFindings: List<CustomRomFinding>,
    overlayFindings: List<CustomRomFinding>,
    symbolFindings: List<CustomRomFinding>,
    nativeAvailable: Boolean,
    symbolScanAvailable: Boolean,
    checkedModificationPropertyCount: Int,
    propertyAreaContextCount: Int,
): List<CustomRomMethodResult> {
    val nativeFileCount =
        platformFileFindings.size + recoveryScripts.size + overlayFindings.size
    return listOf(
        CustomRomMethodResult(
            label = "propertyScan",
            summary = if (propertyFindings.isNotEmpty()) "${propertyFindings.size} hit(s)" else "Clean",
            outcome = if (propertyFindings.isNotEmpty()) CustomRomMethodOutcome.DETECTED else CustomRomMethodOutcome.CLEAN,
            detail = propertyFindings.takeIf { it.isNotEmpty() }
                ?.joinToString(separator = "\n") {
                    "${it.signal} = ${it.detail}"
                },
            kind = CustomRomMethodKind.PROPERTY_SCAN,
            summaryCopy = if (propertyFindings.isNotEmpty()) {
                CustomRomMethodSummary.HitCount(propertyFindings.size)
            } else {
                CustomRomMethodSummary.Clean
            },
        ),
        CustomRomMethodResult(
            label = "buildFieldScan",
            summary = if (buildFindings.isNotEmpty()) "${buildFindings.size} hit(s)" else "Clean",
            outcome = if (buildFindings.isNotEmpty()) CustomRomMethodOutcome.DETECTED else CustomRomMethodOutcome.CLEAN,
            detail = buildFindings.takeIf { it.isNotEmpty() }?.joinToString(separator = "\n") {
                "${it.signal} = ${it.detail}"
            },
            kind = CustomRomMethodKind.BUILD_FIELD_SCAN,
            summaryCopy = if (buildFindings.isNotEmpty()) {
                CustomRomMethodSummary.HitCount(buildFindings.size)
            } else {
                CustomRomMethodSummary.Clean
            },
        ),
        CustomRomMethodResult(
            label = "modificationScan",
            summary = when {
                modificationFindings.isNotEmpty() -> "${modificationFindings.size} signal(s)"
                propertyAreaOverlapContexts.isNotEmpty() -> "Layout error (810)"
                propertyAreaParseFailures > 0 -> "Partial coverage"
                propertyAreaAvailable -> "Clean"
                else -> "Unavailable"
            },
            outcome = when {
                modificationFindings.isNotEmpty() -> CustomRomMethodOutcome.DETECTED
                propertyAreaParseFailures > 0 -> CustomRomMethodOutcome.SUPPORT
                propertyAreaAvailable -> CustomRomMethodOutcome.CLEAN
                else -> CustomRomMethodOutcome.SUPPORT
            },
            detail = when {
                modificationFindings.isNotEmpty() ->
                    buildString {
                        append(modificationFindings.joinToString(separator = "\n") {
                            "${it.category}: ${it.signal} = ${it.summary} (${it.detail})"
                        })
                        if (propertyAreaParseFailures > 0) {
                            append("\nReadable property areas not validated: ")
                            append(propertyAreaParseFailures)
                            append(".")
                        }
                        if (propertyAreaOverlapContexts.isNotEmpty()) {
                            append("\nNativeTest error 810 (overlapping allocations) at: ")
                            append(propertyAreaOverlapContexts.joinToString())
                        }
                    }

                propertyAreaParseFailures > 0 -> buildString {
                    append("Readable property areas not validated: ")
                    append(propertyAreaParseFailures)
                    append(". This is a coverage error, not evidence of property modification.")
                    if (propertyAreaOverlapContexts.isNotEmpty()) {
                        append(" NativeTest error 810 (overlapping allocations) at: ")
                        append(propertyAreaOverlapContexts.joinToString())
                    }
                }

                propertyAreaAvailable -> buildCleanModificationDetail(
                    checkedModificationPropertyCount = checkedModificationPropertyCount,
                    propertyAreaContextCount = propertyAreaContextCount,
                )

                else ->
                    "Native property-area coverage was unavailable on this build."
            },
            kind = CustomRomMethodKind.MODIFICATION_SCAN,
            summaryCopy = when {
                modificationFindings.isNotEmpty() -> CustomRomMethodSummary.SignalCount(modificationFindings.size)
                propertyAreaOverlapContexts.isNotEmpty() -> CustomRomMethodSummary.LayoutError
                propertyAreaParseFailures > 0 -> CustomRomMethodSummary.PartialCoverage
                propertyAreaAvailable -> CustomRomMethodSummary.Clean
                else -> CustomRomMethodSummary.Unavailable
            },
        ),
        CustomRomMethodResult(
            label = "packageScan",
            summary = when {
                packageFindings.isNotEmpty() -> "${packageFindings.size} package(s)"
                packageVisibility == CustomRomPackageVisibility.RESTRICTED -> "Scoped"
                packageVisibility == CustomRomPackageVisibility.UNKNOWN -> "Unavailable"
                else -> "Clean"
            },
            outcome = when {
                packageFindings.isNotEmpty() -> CustomRomMethodOutcome.DETECTED
                packageVisibility != CustomRomPackageVisibility.FULL -> CustomRomMethodOutcome.SUPPORT
                else -> CustomRomMethodOutcome.CLEAN
            },
            detail = when {
                packageFindings.isNotEmpty() -> packageFindings.joinToString(separator = "\n") {
                    "${it.signal}: ${it.detail}"
                }

                packageVisibility == CustomRomPackageVisibility.RESTRICTED ->
                    "PackageManager visibility looked restricted on this device profile."

                packageVisibility == CustomRomPackageVisibility.UNKNOWN ->
                    "PackageManager inventory was unavailable or failed its caller-package baseline."

                else -> null
            },
            kind = CustomRomMethodKind.PACKAGE_SCAN,
            summaryCopy = when {
                packageFindings.isNotEmpty() -> CustomRomMethodSummary.PackageCount(packageFindings.size)
                packageVisibility == CustomRomPackageVisibility.RESTRICTED -> CustomRomMethodSummary.Scoped
                packageVisibility == CustomRomPackageVisibility.UNKNOWN -> CustomRomMethodSummary.Unavailable
                else -> CustomRomMethodSummary.Clean
            },
        ),
        CustomRomMethodResult(
            label = "serviceScan",
            summary = when {
                serviceFindings.isNotEmpty() -> "${serviceFindings.size} service(s)"
                serviceScanAvailable -> "Clean"
                else -> "Unavailable"
            },
            outcome = when {
                serviceFindings.isNotEmpty() -> CustomRomMethodOutcome.DETECTED
                serviceScanAvailable -> CustomRomMethodOutcome.CLEAN
                else -> CustomRomMethodOutcome.SUPPORT
            },
            detail = buildString {
                append(
                    if (serviceScanAvailable) {
                        "Listed services: $listedServiceCount"
                    } else {
                        "ServiceManager could not be fully queried from this process."
                    },
                )
                if (serviceFindings.isNotEmpty()) {
                    appendLine()
                    append(
                        serviceFindings.joinToString(separator = "\n") {
                            "${it.signal}: ${it.detail}"
                        },
                    )
                }
            },
            kind = CustomRomMethodKind.SERVICE_SCAN,
            summaryCopy = when {
                serviceFindings.isNotEmpty() -> CustomRomMethodSummary.ServiceCount(serviceFindings.size)
                serviceScanAvailable -> CustomRomMethodSummary.Clean
                else -> CustomRomMethodSummary.Unavailable
            },
        ),
        CustomRomMethodResult(
            label = "reflectionScan",
            summary = if (reflectionFindings.isNotEmpty()) "Constants found" else "Clean",
            outcome = if (reflectionFindings.isNotEmpty()) CustomRomMethodOutcome.DETECTED else CustomRomMethodOutcome.CLEAN,
            detail = reflectionFindings.takeIf { it.isNotEmpty() }
                ?.joinToString(separator = "\n") {
                    "${it.signal} = ${it.detail}"
                },
            kind = CustomRomMethodKind.REFLECTION_SCAN,
            summaryCopy = if (reflectionFindings.isNotEmpty()) {
                CustomRomMethodSummary.ConstantsFound
            } else {
                CustomRomMethodSummary.Clean
            },
        ),
        CustomRomMethodResult(
            label = "mapsInjection",
            summary = when {
                resourceInjectionFindings.isNotEmpty() -> "${resourceInjectionFindings.size} trace(s)"
                nativeAvailable -> "Clean"
                else -> "Unavailable"
            },
            outcome = when {
                resourceInjectionFindings.isNotEmpty() -> CustomRomMethodOutcome.DETECTED
                nativeAvailable -> CustomRomMethodOutcome.CLEAN
                else -> CustomRomMethodOutcome.SUPPORT
            },
            detail = resourceInjectionFindings.takeIf { it.isNotEmpty() }
                ?.joinToString(separator = "\n\n") {
                    "${it.signal}: ${it.detail}"
                },
            kind = CustomRomMethodKind.MAPS_INJECTION,
            summaryCopy = when {
                resourceInjectionFindings.isNotEmpty() ->
                    CustomRomMethodSummary.TraceCount(resourceInjectionFindings.size)
                nativeAvailable -> CustomRomMethodSummary.Clean
                else -> CustomRomMethodSummary.Unavailable
            },
        ),
        CustomRomMethodResult(
            label = "nativeFiles",
            summary = when {
                nativeFileCount > 0 -> "$nativeFileCount trace(s)"
                nativeAvailable -> "Clean"
                else -> "Unavailable"
            },
            outcome = when {
                nativeFileCount > 0 -> CustomRomMethodOutcome.DETECTED
                nativeAvailable -> CustomRomMethodOutcome.CLEAN
                else -> CustomRomMethodOutcome.SUPPORT
            },
            detail = buildNativeFilesDetail(
                platformFileFindings,
                recoveryScripts,
                overlayFindings
            ),
            kind = CustomRomMethodKind.NATIVE_FILES,
            summaryCopy = when {
                nativeFileCount > 0 -> CustomRomMethodSummary.TraceCount(nativeFileCount)
                nativeAvailable -> CustomRomMethodSummary.Clean
                else -> CustomRomMethodSummary.Unavailable
            },
        ),
        CustomRomMethodResult(
            label = "nativePolicy",
            summary = when {
                policyFindings.isNotEmpty() -> "${policyFindings.size} hit(s)"
                nativeAvailable -> "Clean"
                else -> "Unavailable"
            },
            outcome = when {
                policyFindings.isNotEmpty() -> CustomRomMethodOutcome.DETECTED
                nativeAvailable -> CustomRomMethodOutcome.CLEAN
                else -> CustomRomMethodOutcome.SUPPORT
            },
            detail = policyFindings.takeIf { it.isNotEmpty() }?.joinToString(separator = "\n") {
                "${it.romName}: ${it.detail}"
            },
            kind = CustomRomMethodKind.NATIVE_POLICY,
            summaryCopy = when {
                policyFindings.isNotEmpty() -> CustomRomMethodSummary.HitCount(policyFindings.size)
                nativeAvailable -> CustomRomMethodSummary.Clean
                else -> CustomRomMethodSummary.Unavailable
            },
        ),
        CustomRomMethodResult(
            label = "nativeSymbols",
            summary = when {
                symbolFindings.isNotEmpty() -> "${symbolFindings.size} trace(s)"
                !nativeAvailable -> "Unavailable"
                !symbolScanAvailable -> "Unsupported"
                else -> "Clean"
            },
            outcome = when {
                symbolFindings.isNotEmpty() -> CustomRomMethodOutcome.DETECTED
                !nativeAvailable -> CustomRomMethodOutcome.SUPPORT
                !symbolScanAvailable -> CustomRomMethodOutcome.SUPPORT
                else -> CustomRomMethodOutcome.CLEAN
            },
            detail = when {
                symbolFindings.isNotEmpty() ->
                    symbolFindings.joinToString(separator = "\n") {
                        "${it.signal}: ${it.detail}"
                    }

                !nativeAvailable ->
                    "Native framework coverage was unavailable on this build."

                !symbolScanAvailable ->
                    "Native symbol trace detection only runs on Android 10+."

                else -> null
            },
            kind = CustomRomMethodKind.NATIVE_SYMBOLS,
            summaryCopy = when {
                symbolFindings.isNotEmpty() -> CustomRomMethodSummary.TraceCount(symbolFindings.size)
                !nativeAvailable -> CustomRomMethodSummary.Unavailable
                !symbolScanAvailable -> CustomRomMethodSummary.Unsupported
                else -> CustomRomMethodSummary.Clean
            },
        ),
        CustomRomMethodResult(
            label = "nativeLibrary",
            summary = if (nativeAvailable) "Loaded" else "Unavailable",
            outcome = if (nativeAvailable) CustomRomMethodOutcome.CLEAN else CustomRomMethodOutcome.SUPPORT,
            kind = CustomRomMethodKind.NATIVE_LIBRARY,
            summaryCopy = if (nativeAvailable) CustomRomMethodSummary.Loaded else CustomRomMethodSummary.Unavailable,
        ),
    )
}

internal fun buildCleanModificationDetail(
    checkedModificationPropertyCount: Int,
    propertyAreaContextCount: Int,
): String {
    return buildString {
        append("Tracked property area, serial, and residual value checks were clean")
        if (checkedModificationPropertyCount > 0 || propertyAreaContextCount > 0) {
            append("; checked ")
            if (checkedModificationPropertyCount > 0) {
                append(checkedModificationPropertyCount)
                append(" tracked property name(s)")
            } else {
                append("tracked property names")
            }
        }
        if (propertyAreaContextCount > 0) {
            append(" across ")
            append(propertyAreaContextCount)
            append(" property-area context(s)")
        }
        append('.')
    }
}

internal fun buildNativeFilesDetail(
    platformFileFindings: List<CustomRomFinding>,
    recoveryScripts: List<String>,
    overlayFindings: List<CustomRomFinding>,
): String? {
    return buildString {
        platformFileFindings.forEach { finding ->
            appendLine("${finding.romName}: ${finding.detail}")
        }
        recoveryScripts.forEach { script ->
            appendLine("Script: $script")
        }
        overlayFindings.forEach { finding ->
            appendLine("${finding.romName}: ${finding.detail}")
        }
    }.trim().ifBlank { null }
}
