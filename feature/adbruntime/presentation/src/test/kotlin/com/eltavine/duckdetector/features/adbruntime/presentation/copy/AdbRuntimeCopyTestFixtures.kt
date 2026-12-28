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

package com.eltavine.duckdetector.features.adbruntime.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.adbruntime.domain.AdbInitSocketSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbJdwpSocketSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProbeState
import com.eltavine.duckdetector.features.adbruntime.domain.AdbPropertySnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeReport
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeSample
import com.eltavine.duckdetector.features.adbruntime.domain.AdbSocketPresence
import com.eltavine.duckdetector.features.adbruntime.domain.AdbUnavailableNote
import com.eltavine.duckdetector.features.adbruntime.domain.UsbRuntimeSnapshot
import org.junit.Assert.assertEquals

internal fun assertStatus(actual: DetectorStatus, expected: DetectorStatus) {
    assertEquals("status severity", expected.severity, actual.severity)
    assertEquals("status infoKind", expected.infoKind, actual.infoKind)
}

internal fun assertMessage(text: UiText, key: AdbRuntimeCopyKey) {
    assertEquals(UiText.Message(key), text)
}

internal fun assertLiteral(text: UiText, value: String) {
    assertEquals(UiText.Literal(value), text)
}

internal fun UiText.messageKey(): AdbRuntimeCopyKey =
    (this as? UiText.Message ?: error("Expected Message but was $this")).key as AdbRuntimeCopyKey

internal fun UiText.pluralKey(): AdbRuntimeCopyKey =
    (this as? UiText.Plural ?: error("Expected Plural but was $this")).key as AdbRuntimeCopyKey

internal fun loadingReport(): AdbRuntimeReport = AdbRuntimeReport.loading()

internal fun failedReport(message: String? = "raw scan failure\nsecond line"): AdbRuntimeReport =
    if (message == null) {
        AdbRuntimeReport(stage = com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeStage.FAILED, samples = emptyList(), probed = false)
    } else {
        AdbRuntimeReport.failed(message)
    }

internal fun adbSample(
    usbDebuggingEnabled: Boolean? = false,
    wirelessDebuggingEnabled: Boolean? = false,
    debuggingFeaturesRestricted: Boolean? = false,
    testHarnessMode: String? = "0",
    initAdbdState: String? = "running",
    sysUsbState: String? = "adb",
    usb: UsbRuntimeSnapshot = UsbRuntimeSnapshot(
        state = AdbProbeState.OBSERVED,
        connected = true,
        configured = true,
        functions = setOf("adb"),
    ),
    initSocket: AdbInitSocketSnapshot = AdbInitSocketSnapshot(
        state = AdbProbeState.OBSERVED,
        presence = AdbSocketPresence.PRESENT,
    ),
    jdwpSocket: AdbJdwpSocketSnapshot = AdbJdwpSocketSnapshot(AdbProbeState.NOT_OBSERVED),
): AdbRuntimeSample = AdbRuntimeSample(
    usbDebuggingEnabled = usbDebuggingEnabled,
    wirelessDebuggingEnabled = wirelessDebuggingEnabled,
    debuggingFeaturesRestricted = debuggingFeaturesRestricted,
    properties = AdbPropertySnapshot(
        testHarnessMode = testHarnessMode,
        initAdbdState = initAdbdState,
        sysUsbState = sysUsbState,
    ),
    usb = usb,
    initSocket = initSocket,
    jdwpSocket = jdwpSocket,
)

internal fun adbReport(
    stage: com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeStage = com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeStage.READY,
    platformApiLevel: Int? = 36,
    samples: List<AdbRuntimeSample> = listOf(adbSample()),
    mdnsSamples: List<com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsSnapshot> = emptyList(),
    probed: Boolean = true,
    unavailableReason: String? = null,
    errorMessage: String? = null,
    unavailableNote: AdbUnavailableNote? = null,
): AdbRuntimeReport = AdbRuntimeReport(
    stage = stage,
    platformApiLevel = platformApiLevel,
    samples = samples,
    mdnsSamples = mdnsSamples,
    probed = probed,
    unavailableReason = unavailableReason,
    errorMessage = errorMessage,
    unavailableNote = unavailableNote,
)

internal fun AdbRuntimeReport.cardCopy() = AdbRuntimeCardCopyMapper().map(this)
