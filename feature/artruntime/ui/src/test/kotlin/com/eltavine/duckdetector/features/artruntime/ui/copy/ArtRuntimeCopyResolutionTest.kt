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

package com.eltavine.duckdetector.features.artruntime.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.CopyResolver
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeFailureKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodDetail
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodOutcome
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodResult
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodSummary
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeProbeKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeReport
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeStage
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeUnavailableReason
import com.eltavine.duckdetector.features.artruntime.presentation.ArtRuntimeCardModelMapper
import com.eltavine.duckdetector.features.artruntime.presentation.copy.ArtRuntimeCardCopyMapper
import com.eltavine.duckdetector.features.artruntime.presentation.copy.ArtRuntimeSectionKind
import com.eltavine.duckdetector.features.artruntime.presentation.toDetectorReport
import java.io.File
import java.text.NumberFormat
import java.util.Locale
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

/**
 * Resolves typed ART Runtime copy against the real string resources so the English and simplified
 * Chinese end-to-end wording is verified, not just the descriptor keys.
 */
class ArtRuntimeCopyResolutionTest {
    private val mapper = ArtRuntimeCardCopyMapper()
    private val modelMapper = ArtRuntimeCardModelMapper()
    private val english = ResourceCopyResolver("values")
    private val chinese = ResourceCopyResolver("values-zh-rCN")

    @Test
    fun `stable failures and unavailable reasons resolve in both locales while unknown diagnostics stay raw`() {
        val technical = "IllegalStateException: ArtMethod lookup failed (errno=13)"
        val failed = mapper.map(ArtRuntimeReport.failed(technical, ArtRuntimeFailureKind.PROBE_FAILED))
        assertEquals("ART runtime probe failed: $technical", english.resolve(failed.summary))
        assertEquals("ART 运行时探测失败：$technical", chinese.resolve(failed.summary))

        val blankProbe = mapper.map(ArtRuntimeReport.failed("   ", ArtRuntimeFailureKind.PROBE_FAILED))
        assertEquals(
            "ART runtime detection failed before evidence was collected.",
            english.resolve(blankProbe.summary),
        )
        assertEquals(
            "ART 运行时检测在采集到证据之前失败。",
            chinese.resolve(blankProbe.summary),
        )

        val unknown = mapper.map(ArtRuntimeReport.failed("probe error: errno=13"))
        assertEquals("probe error: errno=13", english.resolve(unknown.summary))
        assertEquals("probe error: errno=13", chinese.resolve(unknown.summary))

        val unavailable = mapper.map(
            ArtRuntimeReport(
                stage = ArtRuntimeStage.READY,
                probed = false,
                unavailableKind = ArtRuntimeUnavailableReason.RUNTIME_FILES_UNOBSERVED,
                unavailableReason = "ART method metadata and /proc/self runtime files could not be observed.",
            ),
        )
        assertEquals(
            "ART method metadata and /proc/self runtime files could not be observed.",
            english.resolve(unavailable.summary),
        )
        assertEquals(
            "无法观测 ART 方法元数据与 /proc/self 运行时文件。",
            chinese.resolve(unavailable.summary),
        )

        val unknownUnavailable = mapper.map(
            ArtRuntimeReport(
                stage = ArtRuntimeStage.READY,
                probed = false,
                unavailableReason = "vendor /proc policy denied access",
            ),
        )
        assertEquals("vendor /proc policy denied access", english.resolve(unknownUnavailable.summary))
        assertEquals("vendor /proc policy denied access", chinese.resolve(unknownUnavailable.summary))
    }

    @Test
    fun `typed method rows localize fixed explanations and fall back to raw legacy values`() {
        val typed = typedMethods()
        val methods = typed + legacyMethod()
        val cardCopy = mapper.map(readyReport(methods))
        val rows = cardCopy.sections.single { it.kind == ArtRuntimeSectionKind.METHODS }.rows
        assertEquals(methods.size, rows.size)

        for (index in typed.indices) {
            val detail = rows[index].detail
                ?: error("Typed method row $index must carry a detail descriptor")
            val canonicalDetail = METHOD_DETAILS[index % METHOD_DETAILS.size]
            val englishValue = english.resolve(rows[index].value)
            val chineseValue = chinese.resolve(rows[index].value)
            assertEquals(TYPED_SUMMARIES[index].second, englishValue)
            assertEquals(TYPED_SUMMARIES_ZH[index], chineseValue)
            assertNotEquals(englishValue, chineseValue)
            assertEquals(canonicalDetail.canonical, english.resolve(detail))
            assertEquals(canonicalDetail.zhResource, chinese.resolve(detail))
            assertNotEquals(canonicalDetail.canonical, chinese.resolve(detail))
            assertTrue(chinese.resolve(detail).contains(canonicalDetail.technicalToken))
        }

        val legacy = rows.last()
        assertEquals("legacy summary %s", english.resolve(legacy.value))
        assertEquals("legacy summary %s", chinese.resolve(legacy.value))
        val legacyDetail = legacy.detail ?: error("Legacy method row must keep its raw detail")
        assertEquals("legacy detail 0x10", english.resolve(legacyDetail))
        assertEquals("legacy detail 0x10", chinese.resolve(legacyDetail))
    }

    @Test
    fun `canonical model and exported report stay English while typed copy renders Chinese`() {
        val technical = "IllegalStateException: ArtMethod lookup failed (errno=13)"
        val failedModel = modelMapper.map(ArtRuntimeReport.failed(technical, ArtRuntimeFailureKind.PROBE_FAILED))
        assertEquals(technical, failedModel.summary)
        assertEquals("ART runtime probe failed", failedModel.subtitle)
        assertEquals("ART runtime scan failed", failedModel.verdict)
        assertEquals("ART 运行时探测失败：$technical", chinese.resolve(failedModel.copy.summary))
        assertEquals("ART 运行时探测失败：$technical", chinese.resolve(failedModel.copy.summaryParagraphs.single()))
        assertEquals("ART runtime scan failed", failedModel.toDetectorReport().verdict)

        val typed = typedMethods()
        val model = modelMapper.map(readyReport(typed))
        assertEquals(TYPED_SUMMARIES.map { it.second }, model.methodRows.map { it.value })
        assertEquals(
            typed.indices.map { METHOD_DETAILS[it % METHOD_DETAILS.size].canonical },
            model.methodRows.map { it.detail },
        )

        val exported = model.toDetectorReport()
        val methodsBlock = exported.blocks.filterIsInstance<ReportBlock.Rows>().single { it.title == "Methods" }
        assertEquals(TYPED_SUMMARIES.map { it.second }, methodsBlock.rows.map { it.value })
        assertEquals(
            typed.indices.map { METHOD_DETAILS[it % METHOD_DETAILS.size].canonical },
            methodsBlock.rows.map { it.detail },
        )
        val copyRows = model.copy.sections.single { it.kind == ArtRuntimeSectionKind.METHODS }.rows
        assertEquals(TYPED_SUMMARIES_ZH, copyRows.map { chinese.resolve(it.value) })
    }

    private fun readyReport(methods: List<ArtRuntimeMethodResult>) = ArtRuntimeReport(
        stage = ArtRuntimeStage.READY,
        probed = true,
        expectedMethodCount = 6,
        auditedMethodCount = 6,
        statusReadable = true,
        tracerPid = 0,
        seccompMode = 2,
        taskListReadable = true,
        totalTaskCount = 6,
        artDaemonThreadCount = 1,
        methods = methods,
    )

    private fun typedMethods(): List<ArtRuntimeMethodResult> =
        TYPED_SUMMARIES.mapIndexed { index, (summaryCopy, canonicalSummary) ->
            val detail = METHOD_DETAILS[index % METHOD_DETAILS.size]
            ArtRuntimeMethodResult(
                probe = ArtRuntimeProbeKind.entries[index % ArtRuntimeProbeKind.entries.size],
                summary = canonicalSummary,
                outcome = ArtRuntimeMethodOutcome.CLEAN,
                detail = detail.canonical,
                summaryCopy = summaryCopy,
                detailCopy = detail.copy,
            )
        }

    private fun legacyMethod() = ArtRuntimeMethodResult(
        probe = ArtRuntimeProbeKind.METHOD_MODIFIERS,
        summary = "legacy summary %s",
        outcome = ArtRuntimeMethodOutcome.CLEAN,
        detail = "legacy detail 0x10",
    )

    private data class DetailFixture(
        val canonical: String,
        val zhResource: String,
        val technicalToken: String,
        val copy: ArtRuntimeMethodDetail,
    )

    /**
     * Minimal resolver over the checked-in resources. Locale-aware number formatting follows the
     * production resolver contract; production resource wiring is covered by the catalog test.
     */
    private class ResourceCopyResolver(localeDir: String) : CopyResolver {
        private val locale = if (localeDir == "values-zh-rCN") Locale.SIMPLIFIED_CHINESE else Locale.US
        private val strings: Map<String, String>
        private val plurals: Map<String, Map<String, String>>

        init {
            val root = resourceFile(localeDir).documentElement
            strings = root.elements("string").associate {
                it.getAttribute("name") to androidText(it.textContent)
            }
            plurals = root.elements("plurals").associate { plural ->
                plural.getAttribute("name") to plural.elements("item").associate {
                    it.getAttribute("quantity") to androidText(it.textContent)
                }
            }
        }

        override fun resolve(text: UiText): String = when (text) {
            is UiText.Literal -> text.value
            is UiText.Message -> template(text.key).let { format(it, it, text.args) }
            is UiText.Plural -> {
                val name = template(text.key)
                val items = plurals[name] ?: error("Missing plural resource $name")
                val quantity = if (text.count == 1L && "one" in items) "one" else "other"
                format(items.getValue(quantity), name, text.args)
            }
        }

        private fun format(template: String, name: String, args: List<TextArg>): String {
            val values = args.map(::argument)
            val rendered = PLACEHOLDER.replace(template) { match ->
                values.getOrNull(match.groupValues[1].toInt() - 1) ?: error("Missing argument for $name")
            }
            check(!PLACEHOLDER.containsMatchIn(rendered)) { "$name kept an unresolved placeholder" }
            return rendered
        }

        private fun argument(arg: TextArg): String = when (arg) {
            is TextArg.Literal -> arg.value
            is TextArg.Count -> NumberFormat.getIntegerInstance(locale).format(arg.value)
            is TextArg.Nested -> resolve(arg.text)
        }

        private fun template(key: CopyKey): String {
            val keyName = (key as? Enum<*>)?.name ?: error("Unsupported copy key $key")
            val name = COPY_PREFIX + keyName.lowercase()
            return strings[name] ?: error("Missing string resource $name")
        }
    }

    private companion object {
        const val COPY_PREFIX = "artruntime_copy_"
        val PLACEHOLDER = Regex("%(\\d+)[$]s")

        val TYPED_SUMMARIES: List<Pair<ArtRuntimeMethodSummary, String>> = listOf(
            ArtRuntimeMethodSummary.NativeFlagged(count = 3) to "3 native-flagged",
            ArtRuntimeMethodSummary.Unavailable to "Unavailable",
            ArtRuntimeMethodSummary.CountPartial(audited = 4, expected = 5) to "4/5 partial",
            ArtRuntimeMethodSummary.CleanWithCount(count = 5) to "5 clean",
            ArtRuntimeMethodSummary.Clean to "Clean",
            ArtRuntimeMethodSummary.Attached to "Attached",
            ArtRuntimeMethodSummary.Review to "Review",
            ArtRuntimeMethodSummary.TracerPartial to "Partial",
            ArtRuntimeMethodSummary.AgentHit to "Agent hit",
            ArtRuntimeMethodSummary.GlibPair to "GLib pair",
            ArtRuntimeMethodSummary.ReadPartial(read = 4, unreadable = 2) to "4 read · 2 unreadable",
        )

        val TYPED_SUMMARIES_ZH = listOf(
            "3 个标记为原生",
            "不可用",
            "4/5（部分）",
            "5 个正常",
            "正常",
            "已附加",
            "需复核",
            "部分完成",
            "命中代理线程",
            "GLib 配对",
            "4 个可读 · 2 个不可读",
        )

        val METHOD_DETAILS = listOf(
            DetailFixture(
                canonical = "Verifies that pure-Java AOSP lifecycle and ClassLoader methods do not carry " +
                    "kAccNative (Modifier.NATIVE) from ArtMethod flag hooks.",
                zhResource = "验证纯 Java AOSP 生命周期与 ClassLoader 方法没有携带来自 ArtMethod 标志挂钩的 " +
                    "kAccNative（Modifier.NATIVE）。",
                technicalToken = "Modifier.NATIVE",
                copy = ArtRuntimeMethodDetail.MODIFIER_FLAGS,
            ),
            DetailFixture(
                canonical = "Correlates Debug.isDebuggerConnected() and waitingForDebugger() with " +
                    "/proc/self/status TracerPid and Seccomp filter state.",
                zhResource = "关联 Debug.isDebuggerConnected()、waitingForDebugger() 与 /proc/self/status 的 " +
                    "TracerPid、Seccomp 过滤器状态。",
                technicalToken = "/proc/self/status",
                copy = ArtRuntimeMethodDetail.DEBUGGER_TRACER,
            ),
            DetailFixture(
                canonical = "Enumerates /proc/self/task/*/comm across ART-attached and native worker threads " +
                    "for instrumentation event loops.",
                zhResource = "枚举 ART 附加线程与原生工作线程的 /proc/self/task/*/comm，以查找插桩事件循环。",
                technicalToken = "/proc/self/task/*/comm",
                copy = ArtRuntimeMethodDetail.TASK_THREADS,
            ),
        )

        fun resourceFile(locale: String): File {
            var directory: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
            val relativePaths = listOf(
                "src/main/res/$locale/strings.xml",
                "ui/src/main/res/$locale/strings.xml",
                "feature/artruntime/ui/src/main/res/$locale/strings.xml",
            )
            while (directory != null) {
                for (relative in relativePaths) {
                    val candidate = File(directory, relative)
                    if (candidate.isFile) return candidate
                }
                directory = directory.parentFile
            }
            error("Cannot locate artruntime $locale strings.xml from ${System.getProperty("user.dir")}")
        }

        fun androidText(raw: String): String {
            val decoded = StringBuilder(raw.length)
            var index = 0
            while (index < raw.length) {
                val char = raw[index++]
                if (char != '\\' || index == raw.length) {
                    decoded.append(char)
                    continue
                }
                decoded.append(
                    when (val escaped = raw[index++]) {
                        'n' -> '\n'
                        't' -> '\t'
                        else -> escaped
                    },
                )
            }
            return decoded.toString()
        }

        fun Element.elements(tagName: String): List<Element> {
            val nodes = getElementsByTagName(tagName)
            return (0 until nodes.length).map { nodes.item(it) as Element }
        }

        val File.documentElement: Element
            get() = DocumentBuilderFactory.newInstance().apply {
                isNamespaceAware = false
                setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            }.newDocumentBuilder().parse(this).documentElement
    }
}
