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
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardCopyMapper
import org.junit.Assert.assertEquals
import org.junit.Test

class DashboardChromeCopyResolutionTest {

    @Test
    fun `chrome loading section and export feedback resolve in both locales`() {
        val chrome = DashboardCopyMapper.overviewChromeCopy(
            versionName = "2.4.0",
            versionCode = 20_400L,
            formattedBuildTimeUtc = "2026-12-28 00:00",
        )
        assertEquals("2.4.0 (20400)", english.resolve(chrome.versionLabel))
        assertEquals("2.4.0 (20400)", chinese.resolve(chrome.versionLabel))
        assertEquals("Build (UTC) · 2026-12-28 00:00", english.resolve(chrome.buildTimeLabel))
        assertEquals("构建时间（UTC）· 2026-12-28 00:00", chinese.resolve(chrome.buildTimeLabel))
        assertEquals("Export full report", english.resolve(chrome.exportHint))
        assertEquals("导出完整报告", chinese.resolve(chrome.exportHint))
        assertEquals("Rescan", english.resolve(chrome.rescan))
        assertEquals("重新扫描", chinese.resolve(chrome.rescan))

        val loading = DashboardCopyMapper.loadingCopy()
        assertEquals("Running local checks", english.resolve(loading.title))
        assertEquals("正在执行本地检查", chinese.resolve(loading.title))
        assertEquals(
            "Dashboard summary will unlock when the detector cards finish collecting evidence.",
            english.resolve(loading.summary),
        )
        assertEquals("检测器卡片完成证据收集后，将显示仪表盘摘要。", chinese.resolve(loading.summary))

        val section = DashboardCopyMapper.detectorSectionCopy(12)
        assertEquals("Detection items", english.resolve(section.title))
        assertEquals("检测项目", chinese.resolve(section.title))
        assertEquals("12 items", english.resolve(section.count))
        assertEquals("12 项", chinese.resolve(section.count))

        assertEquals("Report saved", english.resolve(DashboardCopyMapper.reportSavedCopy()))
        assertEquals("报告已保存", chinese.resolve(DashboardCopyMapper.reportSavedCopy()))
        assertEquals(
            "Save failed: disk full",
            english.resolve(DashboardCopyMapper.reportSaveFailedCopy("disk full")),
        )
        assertEquals(
            "保存失败：disk full",
            chinese.resolve(DashboardCopyMapper.reportSaveFailedCopy("disk full")),
        )
        assertEquals(
            "Save failed",
            english.resolve(DashboardCopyMapper.reportSaveFailedCopy(null)),
        )
        assertEquals(
            "保存失败",
            chinese.resolve(DashboardCopyMapper.reportSaveFailedCopy(null)),
        )
    }

    private val english: CopyResolver by lazy {
        dashboardTestResolver(DashboardCopyTestResources.DEFAULT_LOCALE)
    }
    private val chinese: CopyResolver by lazy {
        dashboardTestResolver(DashboardCopyTestResources.SIMPLIFIED_CHINESE)
    }
}
