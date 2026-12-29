/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.dashboard.ui.copy

import com.eltavine.duckdetector.core.copy.CopyResolver
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.scan.DetectorSummary
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardCopyMapper
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardFindingContentCopy
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardFindingKind
import com.eltavine.duckdetector.features.dashboard.presentation.model.OverviewVerdict
import com.eltavine.duckdetector.features.dashboard.presentation.model.buildDashboardFindings
import com.eltavine.duckdetector.features.dashboard.presentation.model.buildDashboardOverview
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Test

class DashboardCopyResolutionTest {

    @Test
    fun `overview copy renders through templates in english and simplified chinese`() {
        val completedAt = 1_700_000_000_000L
        val scanTime = expectedScanTime(completedAt)
        val overview = buildDashboardOverview(
            contributions = listOf(
                summary("tee", "TEE", DetectorStatus.danger()),
                summary("soter", "Soter", DetectorStatus.warning()),
            ),
            scanDurationMillis = 1_500L,
            scanCompletedAtEpochMillis = completedAt,
        )

        assertEquals("Danger", english.resolve(overview.copy.headline))
        assertEquals("危险", chinese.resolve(overview.copy.headline))
        assertEquals("Start with TEE and Soter.", english.resolve(overview.copy.summary))
        assertEquals("请优先查看 TEE 和 Soter。", chinese.resolve(overview.copy.summary))
        assertEquals("Scanned at $scanTime\nTotal time 1.5s", english.resolve(overview.copy.title))
        assertEquals("扫描时间：$scanTime\n总耗时：1.5 秒", chinese.resolve(overview.copy.title))
        assertEquals(
            listOf("Danger", "Warning", "Ready", "Pending"),
            overview.copy.metrics.map { english.resolve(it.label) },
        )
        assertEquals(
            listOf("危险", "警告", "就绪", "待完成"),
            overview.copy.metrics.map { chinese.resolve(it.label) },
        )
        assertEquals(
            listOf("1", "1", "2", "0"),
            overview.copy.metrics.map { chinese.resolve(UiText.Literal(it.value)) },
        )
    }

    @Test
    fun `every verdict summary renders through its own template`() {
        val summaries = listOf(
            Triple(
                OverviewVerdict.DANGER,
                "Start with TEE.",
                "请优先查看 TEE。",
            ),
            Triple(
                OverviewVerdict.WARNING,
                "Review TEE next.",
                "接下来请检查 TEE。",
            ),
            Triple(
                OverviewVerdict.INFO,
                "TEE need more context before treating results as clean.",
                "需要更多上下文才能将 TEE 的结果判定为无异常。",
            ),
            Triple(
                OverviewVerdict.READY,
                "Detector cards will populate as local checks complete.",
                "随着本地检查完成，检测器卡片将逐步显示。",
            ),
            Triple(
                OverviewVerdict.PENDING,
                "Additional modules are still collecting their local evidence.",
                "其他模块仍在收集本地证据。",
            ),
            Triple(
                OverviewVerdict.OK,
                "Use the detector cards below to inspect local evidence in detail.",
                "可通过下方检测器卡片查看详细的本地证据。",
            ),
        )
        val headlines = mapOf(
            OverviewVerdict.DANGER to ("Danger" to "危险"),
            OverviewVerdict.WARNING to ("Warning" to "警告"),
            OverviewVerdict.INFO to ("Info" to "信息"),
            OverviewVerdict.READY to ("Ready" to "就绪"),
            OverviewVerdict.PENDING to ("Pending" to "待完成"),
            OverviewVerdict.OK to ("OK" to "OK"),
        )
        for ((verdict, englishSummary, chineseSummary) in summaries) {
            val copy = DashboardCopyMapper.overviewCopy(
                verdict = verdict,
                focusTitles = listOf(UiText.Literal("TEE")),
                metrics = emptyList(),
                titleDescribesCompletedScan = false,
                scanDurationMillis = null,
                scanCompletedAtEpochMillis = null,
            )
            assertEquals("English summary for $verdict", englishSummary, english.resolve(copy.summary))
            assertEquals("Chinese summary for $verdict", chineseSummary, chinese.resolve(copy.summary))
            val headline = headlines.getValue(verdict)
            assertEquals("English headline for $verdict", headline.first, english.resolve(copy.headline))
            assertEquals("Chinese headline for $verdict", headline.second, chinese.resolve(copy.headline))
            assertEquals("Security overview", english.resolve(copy.title))
            assertEquals("安全性概览", chinese.resolve(copy.title))
        }
    }

    @Test
    fun `completed scan title renders duration thresholds in both locales`() {
        val completedAt = 1_700_000_000_000L
        val scanTime = expectedScanTime(completedAt)

        fun title(localeDir: String, durationMillis: Long): String {
            val resolver = resolver(localeDir)
            return resolver.resolve(
                DashboardCopyMapper.overviewCopy(
                    verdict = OverviewVerdict.READY,
                    focusTitles = emptyList(),
                    metrics = emptyList(),
                    titleDescribesCompletedScan = true,
                    scanDurationMillis = durationMillis,
                    scanCompletedAtEpochMillis = completedAt,
                ).title,
            )
        }

        assertEquals(
            "Scanned at $scanTime\nTotal time 250ms",
            title(DashboardCopyTestResources.DEFAULT_LOCALE, 250L),
        )
        assertEquals(
            "扫描时间：$scanTime\n总耗时：250 毫秒",
            title(DashboardCopyTestResources.SIMPLIFIED_CHINESE, 250L),
        )
        assertEquals(
            "Scanned at $scanTime\nTotal time 1.5s",
            title(DashboardCopyTestResources.DEFAULT_LOCALE, 1_500L),
        )
        assertEquals(
            "扫描时间：$scanTime\n总耗时：1.5 秒",
            title(DashboardCopyTestResources.SIMPLIFIED_CHINESE, 1_500L),
        )
        assertEquals(
            "Scanned at $scanTime\nTotal time 13s",
            title(DashboardCopyTestResources.DEFAULT_LOCALE, 12_600L),
        )
        assertEquals(
            "扫描时间：$scanTime\n总耗时：13 秒",
            title(DashboardCopyTestResources.SIMPLIFIED_CHINESE, 12_600L),
        )
    }

    @Test
    fun `dashboard owned findings and severity labels render localized copy`() {
        val scan = DashboardCopyMapper.findingCopy(
            kind = DashboardFindingKind.SCAN_STATUS,
            detectorTitle = "ignored canonical title",
            headline = "ignored canonical headline",
            detail = "ignored canonical detail",
            displaySeverity = DetectionSeverity.INFO,
        )
        val scanContent = scan.content as DashboardFindingContentCopy.DashboardOwned
        assertEquals("Scan status", english.resolve(scanContent.title))
        assertEquals("扫描状态", chinese.resolve(scanContent.title))
        assertEquals("Waiting for detector evidence", english.resolve(scanContent.headline))
        assertEquals("正在等待检测器证据", chinese.resolve(scanContent.headline))
        assertEquals(
            "Detector cards will expand as modules finish collecting local evidence.",
            english.resolve(scanContent.detail),
        )
        assertEquals("模块完成本地证据收集后，检测器卡片将展开。", chinese.resolve(scanContent.detail))
        assertEquals("Check", english.resolve(scan.severityLabel))
        assertEquals("待检查", chinese.resolve(scan.severityLabel))

        val overview = DashboardCopyMapper.findingCopy(
            kind = DashboardFindingKind.OVERVIEW,
            detectorTitle = "",
            headline = "",
            detail = "",
            displaySeverity = DetectionSeverity.ALL_CLEAR,
        )
        val overviewContent = overview.content as DashboardFindingContentCopy.DashboardOwned
        assertEquals("Overview", english.resolve(overviewContent.title))
        assertEquals("概览", chinese.resolve(overviewContent.title))
        assertEquals("No urgent findings in ready modules", english.resolve(overviewContent.headline))
        assertEquals("已就绪的模块中没有紧急发现", chinese.resolve(overviewContent.headline))
        assertEquals(
            "Open detector cards below to review detailed local evidence and secondary checks.",
            english.resolve(overviewContent.detail),
        )
        assertEquals(
            "打开下方检测器卡片，查看详细的本地证据和辅助检查。",
            chinese.resolve(overviewContent.detail),
        )
        assertEquals("Clear", english.resolve(overview.severityLabel))
        assertEquals("无异常", chinese.resolve(overview.severityLabel))

        val severities = mapOf(
            DetectionSeverity.DANGER to ("High" to "高"),
            DetectionSeverity.WARNING to ("Medium" to "中"),
            DetectionSeverity.INFO to ("Check" to "待检查"),
            DetectionSeverity.ALL_CLEAR to ("Clear" to "无异常"),
        )
        for ((severity, label) in severities) {
            val copy = DashboardCopyMapper.findingCopy(
                kind = DashboardFindingKind.OVERVIEW,
                detectorTitle = "",
                headline = "",
                detail = "",
                displaySeverity = severity,
            )
            assertEquals("English label for $severity", label.first, english.resolve(copy.severityLabel))
            assertEquals("Chinese label for $severity", label.second, chinese.resolve(copy.severityLabel))
        }
    }

    @Test
    fun `detector sourced findings without typed copy fall back to canonical strings`() {
        val detectorTitle = "Kernel integrity"
        val headline = "Suspicious mounts detected"
        val detail = "Mount namespace differs from init."
        val copy = DashboardCopyMapper.findingCopy(
            kind = DashboardFindingKind.DETECTOR,
            detectorTitle = detectorTitle,
            headline = headline,
            detail = detail,
            displaySeverity = DetectionSeverity.DANGER,
        )

        val content = copy.content as DashboardFindingContentCopy.DetectorSourced
        assertEquals(UiText.Literal(detectorTitle), content.title)
        assertEquals(UiText.Literal(headline), content.headline)
        assertEquals(listOf(UiText.Literal(detail)), content.detail)
        assertEquals("High", english.resolve(copy.severityLabel))
        assertEquals("高", chinese.resolve(copy.severityLabel))

        val built = buildDashboardFindings(
            listOf(
                DetectorSummary(
                    id = DetectorId("kernel"),
                    title = detectorTitle,
                    status = DetectorStatus.danger(),
                    headline = headline,
                    summary = "Summary",
                    ready = true,
                    findingDetail = detail,
                ),
            ),
        ).single()
        assertEquals(
            DashboardFindingContentCopy.DetectorSourced(
                UiText.Literal(detectorTitle),
                UiText.Literal(headline),
                listOf(UiText.Literal(detail)),
            ),
            built.copy.content,
        )
    }

    private fun resolver(localeDir: String): CopyResolver = dashboardTestResolver(localeDir)

    private val english: CopyResolver by lazy { resolver(DashboardCopyTestResources.DEFAULT_LOCALE) }
    private val chinese: CopyResolver by lazy { resolver(DashboardCopyTestResources.SIMPLIFIED_CHINESE) }
    private fun summary(id: String, title: String, status: DetectorStatus): DetectorSummary = DetectorSummary(
        id = DetectorId(id),
        title = title,
        status = status,
        headline = "Headline",
        summary = "Summary",
        ready = true,
    )

    private fun expectedScanTime(epochMillis: Long): String {
        val formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.US)
        return Instant.ofEpochMilli(epochMillis).atZone(ZoneId.systemDefault()).format(formatter)
    }

}
