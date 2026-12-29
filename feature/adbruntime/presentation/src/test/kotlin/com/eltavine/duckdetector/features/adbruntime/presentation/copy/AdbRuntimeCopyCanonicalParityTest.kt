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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.adbruntime.domain.AdbInitSocketSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbJdwpSocketSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsServiceKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProbeState
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProtocolResponseKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProtocolSnapshot
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeReport
import com.eltavine.duckdetector.features.adbruntime.domain.AdbSocketPresence
import com.eltavine.duckdetector.features.adbruntime.domain.UsbRuntimeSnapshot
import com.eltavine.duckdetector.features.adbruntime.presentation.AdbRuntimeCardModelMapper
import com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeDetailRowModel
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Test
import org.w3c.dom.Element

/**
 * Guards against drift between the canonical English presentation contract and the typed
 * localization copy. English is rendered here from the feature's real default resources.
 */
class AdbRuntimeCopyCanonicalParityTest {

    private val english = EnglishResources.load()

    @Test
    fun `loading failed and active reports render the canonical English contract`() {
        listOf(
            loadingReport(),
            failedReport(),
            failedReport(null),
            adbReport(),
            adbReport(
                platformApiLevel = null,
                samples = listOf(adbSample(debuggingFeaturesRestricted = null, testHarnessMode = null)),
            ),
            adbReport(samples = emptyList(), probed = false, unavailableReason = "raw unavailable detail"),
            adbReport(samples = emptyList(), probed = false, unavailableReason = null),
            adbReport(
                platformApiLevel = 34,
                samples = listOf(
                    adbSample(
                        usbDebuggingEnabled = true,
                        wirelessDebuggingEnabled = true,
                        debuggingFeaturesRestricted = false,
                        testHarnessMode = "1",
                        initAdbdState = "stopped",
                        sysUsbState = "adb,ffs",
                        usb = UsbRuntimeSnapshot(
                            state = AdbProbeState.OBSERVED,
                            connected = false,
                            configured = null,
                            functions = setOf("ffs", "adb"),
                            detail = "raw usb",
                        ),
                        initSocket = AdbInitSocketSnapshot(AdbProbeState.OBSERVED, AdbSocketPresence.PRESENT_DENIED, "raw init\nline"),
                        jdwpSocket = AdbJdwpSocketSnapshot(AdbProbeState.OBSERVED, detail = ""),
                    ),
                ),
                mdnsSamples = listOf(
                    AdbMdnsSnapshot(
                        state = AdbProbeState.OBSERVED,
                        serviceKind = AdbMdnsServiceKind.TLS_CONNECT,
                        address = "10.1.2.3",
                        port = 37000,
                        protocol = AdbProtocolSnapshot(AdbProbeState.OBSERVED, AdbProtocolResponseKind.START_TLS, "raw protocol"),
                        detail = "raw mdns\nline",
                    ),
                ),
            ),
            adbReport(
                samples = listOf(
                    adbSample(
                        usbDebuggingEnabled = true,
                        wirelessDebuggingEnabled = false,
                        debuggingFeaturesRestricted = false,
                        testHarnessMode = "0",
                        initAdbdState = null,
                        sysUsbState = null,
                        usb = UsbRuntimeSnapshot(AdbProbeState.UNAVAILABLE, functions = setOf("adb"), detail = "raw unavailable usb"),
                        initSocket = AdbInitSocketSnapshot(AdbProbeState.PERMISSION_REQUIRED, AdbSocketPresence.UNKNOWN, "   "),
                        jdwpSocket = AdbJdwpSocketSnapshot(AdbProbeState.NOT_PROBED),
                    ),
                ),
                mdnsSamples = listOf(
                    AdbMdnsSnapshot(
                        state = AdbProbeState.NOT_OBSERVED,
                        protocol = AdbProtocolSnapshot(AdbProbeState.NOT_OBSERVED, detail = ""),
                        detail = "raw mdns absent",
                    ),
                ),
            ),
            adbReport(
                samples = listOf(
                    adbSample(
                        initAdbdState = "running",
                        sysUsbState = "none",
                        usb = UsbRuntimeSnapshot(AdbProbeState.NOT_OBSERVED),
                        initSocket = AdbInitSocketSnapshot(AdbProbeState.OBSERVED, AdbSocketPresence.PRESENT_DENIED, "raw denied"),
                    ),
                ),
            ),
        ).forEach(::assertParity)
    }

    @Test
    fun `contradiction plural mdns and probe boundary reports preserve canonical semantics`() {
        val stoppedInitOnly = adbSample(
            usbDebuggingEnabled = true,
            wirelessDebuggingEnabled = false,
            debuggingFeaturesRestricted = true,
            testHarnessMode = "0",
            initAdbdState = "stopped",
            sysUsbState = "none",
            usb = UsbRuntimeSnapshot(AdbProbeState.UNAVAILABLE, functions = setOf("adb"), detail = "raw usb unavailable"),
            initSocket = AdbInitSocketSnapshot(AdbProbeState.OBSERVED, AdbSocketPresence.PRESENT),
            jdwpSocket = AdbJdwpSocketSnapshot(AdbProbeState.UNAVAILABLE, detail = "raw jdwp unavailable"),
            )
        val allThree = adbSample(
            usbDebuggingEnabled = null,
            wirelessDebuggingEnabled = null,
            debuggingFeaturesRestricted = null,
            testHarnessMode = null,
            initAdbdState = "Stopped",
            sysUsbState = null,
            usb = UsbRuntimeSnapshot(AdbProbeState.OBSERVED),
            initSocket = AdbInitSocketSnapshot(AdbProbeState.OBSERVED, AdbSocketPresence.PRESENT),
            jdwpSocket = AdbJdwpSocketSnapshot(AdbProbeState.OBSERVED, "raw jdwp"),
        )
        val stableProtocol = AdbMdnsSnapshot(
            state = AdbProbeState.OBSERVED,
            serviceKind = AdbMdnsServiceKind.LEGACY_TCP,
            address = "127.0.0.1",
            port = 5555,
            protocol = AdbProtocolSnapshot(AdbProbeState.OBSERVED, AdbProtocolResponseKind.CONNECT),
        )
        val inactive = adbSample(
            usbDebuggingEnabled = true,
            wirelessDebuggingEnabled = true,
            debuggingFeaturesRestricted = true,
            testHarnessMode = "1",
            initAdbdState = "other",
            sysUsbState = "mtp",
            usb = UsbRuntimeSnapshot(AdbProbeState.NOT_OBSERVED, connected = false, configured = true, functions = emptySet()),
            initSocket = AdbInitSocketSnapshot(AdbProbeState.NOT_OBSERVED, AdbSocketPresence.ABSENT, "   "),
            jdwpSocket = AdbJdwpSocketSnapshot(AdbProbeState.NOT_OBSERVED, detail = "   "),
        )
        listOf(
            adbReport(platformApiLevel = null, samples = listOf(stoppedInitOnly, stoppedInitOnly)),
            adbReport(platformApiLevel = 33, samples = listOf(allThree, allThree), mdnsSamples = listOf(stableProtocol, stableProtocol)),
            adbReport(
                samples = listOf(inactive),
                mdnsSamples = listOf(
                    AdbMdnsSnapshot(
                        state = AdbProbeState.PERMISSION_REQUIRED,
                        serviceKind = AdbMdnsServiceKind.TLS_CONNECT,
                        address = "192.168.0.2",
                        protocol = AdbProtocolSnapshot(
                            state = AdbProbeState.UNAVAILABLE,
                            responseKind = AdbProtocolResponseKind.CONNECT,
                            detail = "raw protocol\nsecond",
                        ),
                        detail = "raw mdns permission",
                    ),
                ),
            ),
            adbReport(
                samples = listOf(inactive),
                mdnsSamples = listOf(
                    AdbMdnsSnapshot(
                        state = AdbProbeState.OBSERVED,
                        serviceKind = AdbMdnsServiceKind.TLS_CONNECT,
                        address = "fe80::1",
                        protocol = AdbProtocolSnapshot(AdbProbeState.NOT_PROBED),
                    ),
                ),
            ),
        ).forEach(::assertParity)
    }

    private fun assertParity(report: AdbRuntimeReport) {
        val canonical = AdbRuntimeCardModelMapper().map(report)
        val copy = canonical.copy
        assertEquals("title", canonical.title, english.render(copy.title))
        assertEquals("subtitle", canonical.subtitle, english.render(copy.subtitle))
        assertEquals("verdict", canonicalPluralToEnglish(canonical.verdict), english.render(copy.verdict))
        assertEquals("summary", canonical.summary, english.render(copy.summary))
        assertEquals(
            listOf("Inconsistencies", "Impact", "Detection methods", "Scan summary"),
            listOf(
                copy.inconsistenciesSectionTitle,
                copy.impactSectionTitle,
                copy.detectionMethodsSectionTitle,
                copy.scanSummarySectionTitle,
            ).map(english::render),
        )
        assertEquals("header fact count", canonical.headerFacts.size, copy.headerFacts.size)
        canonical.headerFacts.zip(copy.headerFacts).forEachIndexed { index, (expected, actual) ->
            assertEquals("header[$index] label", expected.label, english.render(actual.label))
            assertEquals("header[$index] value", expected.value, english.render(actual.value))
            assertSameStatus("header[$index] status", expected.status, actual.status)
        }
        assertRows("signals", canonical.signalRows, copy.signalRows)
        assertRows("impact", canonical.impactRows, copy.impactRows)
        assertRows("methods", canonical.methodRows, copy.methodRows)
        assertRows("scan", canonical.scanRows, copy.scanRows)
    }

    private fun assertRows(
        name: String,
        canonicalRows: List<AdbRuntimeDetailRowModel>,
        copyRows: List<com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeDetailRowCopy>,
    ) {
        assertEquals("$name row count", canonicalRows.size, copyRows.size)
        canonicalRows.zip(copyRows).forEachIndexed { index, (expected, actual) ->
            assertEquals("$name[$index] label", expected.label, english.render(actual.label))
            assertEquals("$name[$index] value", canonicalPluralToEnglish(expected.value), english.render(actual.value))
            assertSameStatus("$name[$index] status", expected.status, actual.status)
            val actualDetail = if (actual.detail.isEmpty()) null else actual.detail.joinToString("\n", transform = english::render)
            assertEquals("$name[$index] detail", expected.detail, actualDetail)
        }
    }

    private fun assertSameStatus(label: String, expected: DetectorStatus, actual: DetectorStatus) {
        assertEquals("$label severity", expected.severity, actual.severity)
        assertEquals("$label infoKind", expected.infoKind, actual.infoKind)
    }

    private fun canonicalPluralToEnglish(value: String): String {
        val match = Regex("""^(\d+) runtime contradiction\(s\)$""").matchEntire(value) ?: return value
        val count = match.groupValues[1].toInt()
        return if (count == 1) "1 runtime contradiction" else "$count runtime contradictions"
    }

    private class EnglishResources(
        private val strings: Map<String, String>,
        private val plurals: Map<String, Map<String, String>>,
    ) {
        fun render(text: UiText): String = when (text) {
            is UiText.Literal -> text.value
            is UiText.Message -> format(template(text.key), text.args)
            is UiText.Plural -> {
                val entries = plurals[resourceName(text.key)] ?: error("Missing plurals ${text.key}")
                format(entries[if (text.count == 1L) "one" else "other"] ?: error("Missing plural form for ${text.key}"), text.args)
            }
        }

        private fun template(key: Any): String = strings[resourceName(key)] ?: error("Missing string $key")

        private fun resourceName(key: Any): String = "adbruntime_copy_${(key as AdbRuntimeCopyKey).name.lowercase()}"

        private fun format(template: String, args: List<TextArg>): String =
            Regex("%(\\d+)\\\$s").replace(template) { match ->
                val arg = args[match.groupValues[1].toInt() - 1]
                when (arg) {
                    is TextArg.Literal -> arg.value
                    is TextArg.Count -> arg.value.toString()
                    is TextArg.Nested -> render(arg.text)
                }
            }

        companion object {
            fun load(): EnglishResources {
                val file = locate()
                val factory = DocumentBuilderFactory.newInstance()
                factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
                val document = factory.newDocumentBuilder().parse(file)
                val strings = mutableMapOf<String, String>()
                val plurals = mutableMapOf<String, MutableMap<String, String>>()
                val topLevel = document.documentElement.childNodes
                for (index in 0 until topLevel.length) {
                    val element = topLevel.item(index) as? Element ?: continue
                    when (element.tagName) {
                        "string" -> strings[element.getAttribute("name")] = unescape(element.textContent)
                        "plurals" -> {
                            val entries = mutableMapOf<String, String>()
                            val items = element.childNodes
                            for (itemIndex in 0 until items.length) {
                                val item = items.item(itemIndex) as? Element ?: continue
                                if (item.tagName == "item") {
                                    entries[item.getAttribute("quantity")] = unescape(item.textContent)
                                }
                            }
                            plurals[element.getAttribute("name")] = entries
                        }
                    }
                }
                return EnglishResources(strings, plurals)
            }

            private fun locate(): File {
                var directory: File? = File(System.getProperty("user.dir")).absoluteFile
                while (directory != null) {
                    val candidate = File(directory, "feature/adbruntime/ui/src/main/res/values/strings.xml")
                    if (candidate.isFile) return candidate
                    directory = directory.parentFile
                }
                error("Cannot locate ADB Runtime English string resources")
            }

            private fun unescape(raw: String): String = buildString {
                var index = 0
                while (index < raw.length) {
                    val current = raw[index]
                    if (current == '\\' && index + 1 < raw.length) {
                        when (val escaped = raw[index + 1]) {
                            'n' -> append('\n')
                            't' -> append('\t')
                            else -> append(escaped)
                        }
                        index += 2
                    } else {
                        append(current)
                        index += 1
                    }
                }
            }
        }
    }
}
