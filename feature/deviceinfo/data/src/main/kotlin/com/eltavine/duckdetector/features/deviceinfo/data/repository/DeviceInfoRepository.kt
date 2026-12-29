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

package com.eltavine.duckdetector.features.deviceinfo.data.repository

import android.content.Context
import android.hardware.display.DisplayManager
import android.os.Build
import android.view.Display
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoEntry
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoField
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoKey
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoReport
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoScanner
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoSection
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoSectionKind
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoStage
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoValueAvailability
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Locale
import java.util.TimeZone

class DeviceInfoRepository(
    context: Context,
) : DeviceInfoScanner {

    private val appContext = context.applicationContext

    override suspend fun scan(): DeviceInfoReport = withContext(Dispatchers.IO) {
        runCatching {
            buildReport()
        }.getOrElse { throwable ->
            val message = throwable.message
            if (message != null) {
                DeviceInfoReport.failed(message)
            } else {
                DeviceInfoReport.collectionFailed()
            }
        }
    }

    private fun buildReport(): DeviceInfoReport {
        val configuration = appContext.resources.configuration
        val displayMetrics = appContext.resources.displayMetrics
        val locale = configuration.locales[0] ?: Locale.getDefault()
        val displayManager = appContext.getSystemService(DisplayManager::class.java)
        val display = displayManager?.getDisplay(Display.DEFAULT_DISPLAY)
            ?: displayManager?.displays?.firstOrNull()
        val resolution = "${displayMetrics.widthPixels} x ${displayMetrics.heightPixels}"
        val density = "${displayMetrics.densityDpi} dpi (${formatDecimal(displayMetrics.density)}x)"
        val refreshRate = display?.refreshRate?.takeIf { it > 0f }?.let { "${formatDecimal(it)} Hz" }
        val kernelVersion = System.getProperty("os.version")
        val localeTag = locale.toLanguageTag()
        val timeZoneId = TimeZone.getDefault().id

        val sections = listOf(
            DeviceInfoSection(
                kind = DeviceInfoSectionKind.IDENTITY,
                entries = listOf(
                    entry(DeviceInfoField.BRAND, "Brand", Build.BRAND, key = DeviceInfoKey.BRAND),
                    entry(DeviceInfoField.MANUFACTURER, "Manufacturer", Build.MANUFACTURER),
                    entry(DeviceInfoField.MODEL, "Model", Build.MODEL, key = DeviceInfoKey.MODEL),
                    entry(DeviceInfoField.DEVICE, "Device", Build.DEVICE),
                    entry(DeviceInfoField.PRODUCT, "Product", Build.PRODUCT),
                    entry(DeviceInfoField.BOARD, "Board", Build.BOARD),
                ),
            ),
            DeviceInfoSection(
                kind = DeviceInfoSectionKind.BUILD,
                entries = listOf(
                    entry(DeviceInfoField.HARDWARE, "Hardware", Build.HARDWARE),
                    entry(DeviceInfoField.BOOTLOADER, "Bootloader", Build.BOOTLOADER),
                    entry(
                        DeviceInfoField.FINGERPRINT,
                        "Fingerprint",
                        Build.FINGERPRINT,
                        detailMonospace = true,
                    ),
                    entry(DeviceInfoField.BUILD_ID, "Build ID", Build.ID),
                    entry(DeviceInfoField.INCREMENTAL, "Incremental", Build.VERSION.INCREMENTAL),
                    entry(DeviceInfoField.BUILD_TYPE, "Build type", Build.TYPE),
                ),
            ),
            DeviceInfoSection(
                kind = DeviceInfoSectionKind.ANDROID,
                entries = listOf(
                    entry(DeviceInfoField.TAGS, "Tags", Build.TAGS),
                    entry(DeviceInfoField.BUILD_USER, "Build user", Build.USER),
                    entry(DeviceInfoField.BUILD_HOST, "Build host", Build.HOST),
                    entry(
                        DeviceInfoField.SDK,
                        "SDK",
                        Build.VERSION.SDK_INT.toString(),
                        key = DeviceInfoKey.SDK,
                    ),
                    entry(
                        DeviceInfoField.RELEASE,
                        "Release",
                        Build.VERSION.RELEASE,
                        key = DeviceInfoKey.ANDROID_RELEASE,
                    ),
                    entry(DeviceInfoField.CODENAME, "Codename", Build.VERSION.CODENAME),
                ),
            ),
            DeviceInfoSection(
                kind = DeviceInfoSectionKind.RUNTIME,
                entries = listOf(
                    entry(
                        DeviceInfoField.SECURITY_PATCH,
                        "Security patch",
                        Build.VERSION.SECURITY_PATCH,
                    ),
                    entry(
                        DeviceInfoField.PREVIEW_SDK,
                        "Preview SDK",
                        Build.VERSION.PREVIEW_SDK_INT.toString(),
                    ),
                    entry(
                        DeviceInfoField.PRIMARY_ABI,
                        "Primary ABI",
                        Build.SUPPORTED_ABIS.firstOrNull(),
                    ),
                    entry(
                        DeviceInfoField.ABI_LIST,
                        "ABI list",
                        Build.SUPPORTED_ABIS.takeIf { it.isNotEmpty() }?.joinToString(),
                        detailMonospace = true,
                    ),
                    entry(
                        DeviceInfoField.ABI_32,
                        "32-bit ABIs",
                        Build.SUPPORTED_32_BIT_ABIS.takeIf { it.isNotEmpty() }?.joinToString(),
                        detailMonospace = true,
                    ),
                    entry(
                        DeviceInfoField.ABI_64,
                        "64-bit ABIs",
                        Build.SUPPORTED_64_BIT_ABIS.takeIf { it.isNotEmpty() }?.joinToString(),
                        detailMonospace = true,
                    ),
                ),
            ),
            DeviceInfoSection(
                kind = DeviceInfoSectionKind.CONTEXT,
                entries = listOf(
                    entry(DeviceInfoField.KERNEL, "Kernel", kernelVersion, detailMonospace = true),
                    entry(DeviceInfoField.LOCALE, "Locale", localeTag),
                    entry(DeviceInfoField.TIME_ZONE, "Time zone", timeZoneId),
                    entry(DeviceInfoField.RESOLUTION, "Resolution", resolution),
                    entry(DeviceInfoField.DENSITY, "Density", density),
                    entry(DeviceInfoField.REFRESH_RATE, "Refresh rate", refreshRate),
                ),
            ),
        )

        return DeviceInfoReport(
            stage = DeviceInfoStage.READY,
            sections = sections,
        )
    }

    private fun entry(
        field: DeviceInfoField,
        label: String,
        rawValue: String?,
        detailMonospace: Boolean = false,
        key: DeviceInfoKey? = null,
    ): DeviceInfoEntry {
        val normalized = rawValue?.trim()?.takeIf { it.isNotEmpty() }
        return DeviceInfoEntry(
            label = label,
            value = normalized ?: "Unavailable",
            detailMonospace = detailMonospace,
            key = key,
            field = field,
            availability = if (normalized == null) {
                DeviceInfoValueAvailability.UNAVAILABLE
            } else {
                DeviceInfoValueAvailability.AVAILABLE
            },
        )
    }

    private fun formatDecimal(value: Float): String {
        return if (value % 1f == 0f) {
            value.toInt().toString()
        } else {
            String.format(Locale.US, "%.1f", value)
        }
    }
}
