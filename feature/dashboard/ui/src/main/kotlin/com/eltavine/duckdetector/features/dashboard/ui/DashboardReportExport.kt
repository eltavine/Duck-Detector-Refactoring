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

package com.eltavine.duckdetector.features.dashboard.ui

import android.os.Build
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.platform.LocalContext
import com.eltavine.duckdetector.core.ui.LocalAppBuildInfo
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.detector.DetectorSession
import com.eltavine.duckdetector.core.ui.detector.DeviceProfileSession
import com.eltavine.duckdetector.core.ui.detector.mergeSharedAuditReports
import com.eltavine.duckdetector.core.ui.presentation.formatBuildTimeUtc
import com.eltavine.duckdetector.core.ui.shareExport
import com.eltavine.duckdetector.features.dashboard.presentation.export.DashboardExport
import com.eltavine.duckdetector.features.dashboard.presentation.export.DashboardReportRenderer
import com.eltavine.duckdetector.features.dashboard.presentation.export.ExportHeader
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardCopyMapper
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardUiState
import com.eltavine.duckdetector.features.dashboard.ui.copy.rememberDashboardCopyResolver
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun rememberReportExporter(
    uiState: DashboardUiState,
    orderedDetectors: List<DetectorSession>,
    deviceProfile: DeviceProfileSession,
): () -> Unit {
    val coroutineScope = rememberCoroutineScope()
    val context = LocalContext.current
    val copyResolver = rememberDashboardCopyResolver()
    val reportSavedMessage = remember(copyResolver) {
        copyResolver.resolve(DashboardCopyMapper.reportSavedCopy())
    }
    val buildInfo = LocalAppBuildInfo.current
    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("text/plain"),
    ) { uri ->
        if (uri != null) coroutineScope.launch {
            try {
                val text = DashboardReportRenderer.render(
                    DashboardExport(
                        header = ExportHeader(
                            versionName = buildInfo.versionName,
                            versionCode = buildInfo.versionCode,
                            buildHash = buildInfo.buildHash,
                            buildTime = formatBuildTimeUtc(buildInfo.buildTimeUtc),
                            reportTime = SimpleDateFormat("yyyy-MM-dd HH:mm:ss (z)", Locale.US).format(Date()),
                        ),
                        overview = uiState.overview,
                        topFindings = uiState.topFindings,
                        detectors = orderedDetectors.map { it.report() },
                        device = deviceProfile.report(),
                        sharedAudit = mergeSharedAuditReports(orderedDetectors.mapNotNull { it.sharedAudit() }),
                    ),
                )
                val bytesToWrite = text.toByteArray(Charsets.UTF_8)
                withContext(Dispatchers.IO) {
                    checkNotNull(context.contentResolver.openOutputStream(uri)).use { stream ->
                        stream.write(bytesToWrite)
                    }
                }
                Toast.makeText(
                    context,
                    reportSavedMessage,
                    Toast.LENGTH_SHORT,
                ).show()
                context.shareExport(uri, "text/plain")
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (e: Exception) {
                val feedback = DashboardCopyMapper.reportSaveFailedCopy(
                    e.message?.takeIf(String::isNotBlank),
                )
                Toast.makeText(
                    context,
                    copyResolver.resolve(feedback),
                    Toast.LENGTH_SHORT,
                ).show()
            }
        }
    }
    return { exportLauncher.launch(generateExportReportFileName()) }
}

internal fun generateExportReportFileName(
    model: String = Build.MODEL,
    nowEpochMillis: Long = System.currentTimeMillis(),
): String {
    val sanitizedModel = model.trim().ifBlank { "unknown" }
        .replace(Regex("[^a-zA-Z0-9._-]"), "_")
    // Filenames are machine-readable and must not vary with the device language/locale.
    val timestampFormat = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.ROOT).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }
    val timestamp = timestampFormat.format(Date(nowEpochMillis))
    return "duck_detector_report_${sanitizedModel}_$timestamp.txt"
}
