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

package com.eltavine.duckdetector.features.lsposed.domain

import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedMethodCopy
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedSignalCopy

enum class LSPosedStage {
    LOADING,
    READY,
    FAILED,
}

enum class LSPosedSignalGroup {
    RUNTIME,
    PACKAGES,
    BINDER,
    POLICY,
    NATIVE,
}

enum class LSPosedSignalSeverity(
    val label: String,
) {
    DANGER("Danger"),
    WARNING("Review"),
}

enum class LSPosedMethodOutcome {
    INFO,
    CLEAN,
    WARNING,
    DETECTED,
    SUPPORT,
}

enum class LSPosedPackageVisibility {
    FULL,
    RESTRICTED,
    UNKNOWN,
}

/** The probe that raised a signal. */
enum class LSPosedProbe {
    CLASS,
    CLASS_LOADER,
    BRIDGE_FIELD,
    PACKAGE,
    STACK,
    HOOK_CALLBACK,
    BINDER,
    ZYGOTE_PERMISSION,
    RUNTIME_ARTIFACT,
    LOGCAT,
    DIRTY_POLICY,
    STARTUP_IO,
    NATIVE_TRACE,
    ART_CLASSLOADER,
    PACKAGE_MANAGER,
}

data class LSPosedSignal(
    val id: String,
    val probe: LSPosedProbe,
    val label: String,
    val value: String,
    val group: LSPosedSignalGroup,
    val severity: LSPosedSignalSeverity,
    val detail: String,
    val detailMonospace: Boolean = false,
    /** Typed raw heap evidence. Not an attribution or a separate positive signal. */
    val heapEvidence: LSPosedHeapEvidence? = null,
    /** Localizable copy; canonical [label], [value] and [detail] remain the English export. */
    val copy: LSPosedSignalCopy? = null,
)

data class LSPosedHeapEvidence(
    val keyword: String,
    val identifier: String?,
    val region: String,
    val phase: String,
    val sample: String,
    val regionOffset: Long,
    val startupArgumentLike: Boolean,
    val surroundingToken: String? = null,
)

data class LSPosedHeapSample(
    val phase: String = "",
    val captured: Boolean = false,
    val available: Boolean = false,
    val hitCount: Int = 0,
    val scannedRegions: Int = 0,
    val matches: List<LSPosedHeapEvidence> = emptyList(),
    val mappedBytes: Long = 0,
    val residentBytes: Long = 0,
    val readBytes: Long = 0,
    val budgetExhausted: Boolean = false,
    val coverageComplete: Boolean = false,
    val coverageKnown: Boolean = false,
)

/** The methods an LSPosed scan reports, in report order; [label] is the key each method is listed under. */
enum class LSPosedMethod(val label: String) {
    CLASS_LOAD("Class load"),
    CLASS_LOADER_CHAIN("ClassLoader chain"),
    XPOSED_BRIDGE_FIELDS("XposedBridge fields"),
    PACKAGE_CATALOG("Package catalog"),
    XPOSED_META_DATA("Xposed meta-data"),
    STACK_TRACE("Stack trace"),
    HOOK_CALLBACKS("Hook callbacks"),
    BINDER_BRIDGE("Binder bridge"),
    SYSTEM_SERVER_OUTPUT("System server output"),
    BINDER_TIMING("Binder timing observation"),
    ZYGOTE_PERMISSIONS("Zygote permissions"),
    RUNTIME_ARTIFACTS("Runtime artifacts"),
    LOGCAT_LEAKS("Logcat leaks"),
    DIRTY_SEPOLICY("Dirty sepolicy"),
    STARTUP_IO("Cold-start I/O comparison"),
    NATIVE_MAPS("Native maps"),
    NATIVE_HEAP("Native heap"),
    NATIVE_LIBRARY("Native library"),
    ART_CLASSLOADERS("ART ClassLoaders"),
    PACKAGE_MANAGER_PROBE("Package Manager validation"),
    SIGNAL_SUMMARY("Signal summary"),
}

data class LSPosedMethodResult(
    val method: LSPosedMethod,
    val summary: String,
    val outcome: LSPosedMethodOutcome,
    val detail: String,
    /** Localizable copy; canonical [label], [summary] and [detail] remain the English export. */
    val copy: LSPosedMethodCopy? = null,
) {
    val label: String
        get() = method.label
}

data class LSPosedReport(
    val stage: LSPosedStage,
    val nativeAvailable: Boolean,
    val nativeMapsAvailable: Boolean,
    val nativeHeapAvailable: Boolean,
    val zygotePermissionAvailable: Boolean,
    val runtimeArtifactAvailable: Boolean,
    val logcatAvailable: Boolean,
    val dirtyPolicyAvailable: Boolean,
    val packageVisibility: LSPosedPackageVisibility,
    val signals: List<LSPosedSignal>,
    val methods: List<LSPosedMethodResult>,
    val managerPackageCount: Int,
    val moduleAppCount: Int,
    val classHitCount: Int,
    val classLoaderHitCount: Int,
    val bridgeFieldHitCount: Int,
    val stackHitCount: Int,
    val callbackHitCount: Int,
    val binderHitCount: Int,
    val runtimeArtifactHitCount: Int,
    val logcatHitCount: Int,
    val nativeMapsHitCount: Int,
    val nativeHeapHitCount: Int,
    val nativeHeapScannedRegions: Int,
    val nativeArtClassLoaderAvailable: Boolean = false,
    val nativeArtClassLoaderCount: Int = 0,
    val nativeArtClassLoaderHitCount: Int = 0,
    val classLoaderCensus: LSPosedClassLoaderCensus = LSPosedClassLoaderCensus(),
    /** Early drives the Heap signal; fresh Runtime Heap remains diagnostic-only. */
    val earlyHeap: LSPosedHeapSample = LSPosedHeapSample(),
    val runtimeHeap: LSPosedHeapSample = LSPosedHeapSample(),
    val heapAssessment: LSPosedHeapAssessment = LSPosedHeapAssessment(),
    /** A SELinux oracle that passed its own controls allowed untrusted_app to read lsposed_file. */
    val lsposedPolicyRuleExposed: Boolean = false,
    val errorMessage: String? = null,
    val legacyServerCoverageLimited: Boolean = false,
    val legacyTimingCoverageLimited: Boolean = false,
    val startupIo: LSPosedStartupIo? = null,
    val packageManagerObservation: LSPosedPackageManagerObservation = LSPosedPackageManagerObservation(),
) {
    val dangerSignalCount: Int
        get() = signals.count { it.severity == LSPosedSignalSeverity.DANGER }

    val warningSignalCount: Int
        get() = signals.count { it.severity == LSPosedSignalSeverity.WARNING }

    val runtimeSignalCount: Int
        get() = signals.count {
            it.group == LSPosedSignalGroup.RUNTIME ||
                    it.group == LSPosedSignalGroup.BINDER ||
                    it.group == LSPosedSignalGroup.NATIVE
        }

    val packageSignalCount: Int
        get() = signals.count { it.group == LSPosedSignalGroup.PACKAGES }

    val nativeTraceCount: Int
        get() = signals.count { it.group == LSPosedSignalGroup.NATIVE }

    val policySignalCount: Int
        get() = signals.count { it.group == LSPosedSignalGroup.POLICY }

    val hasDangerSignals: Boolean
        get() = dangerSignalCount > 0

    val hasWarningSignals: Boolean
        get() = warningSignalCount > 0

    companion object {
        fun loading(): LSPosedReport {
            return LSPosedReport(
                stage = LSPosedStage.LOADING,
                nativeAvailable = true,
                nativeMapsAvailable = true,
                nativeHeapAvailable = true,
                zygotePermissionAvailable = true,
                runtimeArtifactAvailable = true,
                logcatAvailable = true,
                dirtyPolicyAvailable = true,
                packageVisibility = LSPosedPackageVisibility.UNKNOWN,
                signals = emptyList(),
                methods = emptyList(),
                managerPackageCount = 0,
                moduleAppCount = 0,
                classHitCount = 0,
                classLoaderHitCount = 0,
                bridgeFieldHitCount = 0,
                stackHitCount = 0,
                callbackHitCount = 0,
                binderHitCount = 0,
                runtimeArtifactHitCount = 0,
                logcatHitCount = 0,
                nativeMapsHitCount = 0,
                nativeHeapHitCount = 0,
                nativeHeapScannedRegions = 0,
                nativeArtClassLoaderAvailable = true,
                packageManagerObservation = LSPosedPackageManagerObservation(
                    state = LSPosedPackageManagerState.CLEAN_REJECTED,
                ),
            )
        }

        fun failed(message: String): LSPosedReport {
            return loading().copy(
                stage = LSPosedStage.FAILED,
                nativeAvailable = false,
                nativeMapsAvailable = false,
                nativeHeapAvailable = false,
                zygotePermissionAvailable = false,
                dirtyPolicyAvailable = false,
                errorMessage = message,
            )
        }
    }
}
