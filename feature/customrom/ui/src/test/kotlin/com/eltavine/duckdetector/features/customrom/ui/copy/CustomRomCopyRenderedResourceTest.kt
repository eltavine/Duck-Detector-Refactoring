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

package com.eltavine.duckdetector.features.customrom.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.customrom.domain.CustomRomPackageVisibility
import com.eltavine.duckdetector.features.customrom.domain.CustomRomReport
import com.eltavine.duckdetector.features.customrom.domain.CustomRomStage
import com.eltavine.duckdetector.features.customrom.presentation.CustomRomCardModelMapper
import com.eltavine.duckdetector.features.customrom.presentation.copy.CustomRomCopyKey
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

/**
 * Renders the mapper's typed ROM header through the real Android string resources so an ignored
 * formatting argument fails just as it would on a device.
 */
class CustomRomCopyRenderedResourceTest {
    @Test
    fun overflowRendersMergedPairAndRemainingCountForTwoThreeAndFourNames() {
        val names = listOf("LineageOS", "PixelExperience", "crDroid", "AOSPA")
        val expected = mapOf(
            2 to "LineageOS/PixelExperience",
            3 to "LineageOS/PixelExperience +1",
            4 to "LineageOS/PixelExperience +2",
        )
        listOf("values", "values-zh-rCN").forEach { localeDir ->
            val templates = stringResources(localeDir)
            expected.forEach { (count, rendered) ->
                val report = readyReport(names.take(count))
                val cardCopy = CustomRomCardModelMapper().map(report).cardCopy
                val roms = cardCopy.headerFacts.single { fact ->
                    (fact.label as? UiText.Message)?.key == CustomRomCopyKey.LABEL_ROMS
                }
                assertEquals(
                    "$localeDir: $count ROM names",
                    rendered,
                    render(roms.value, templates),
                )
            }
        }
    }

    private fun render(text: UiText, templates: Map<String, String>): String = when (text) {
        is UiText.Literal -> text.value
        is UiText.Message -> format(template(text.key, templates), text.args, templates)
        is UiText.Plural -> error("ROM header must not use plural resources: $text")
    }

    private fun template(key: CopyKey, templates: Map<String, String>): String {
        val customRomKey = key as? CustomRomCopyKey
            ?: error("Unexpected custom ROM resource key: $key")
        return templates["customrom_copy_${customRomKey.name.lowercase()}"]
            ?: error("Missing custom ROM resource for $key")
    }

    private fun format(template: String, args: List<TextArg>, templates: Map<String, String>): String {
        var rendered = template
        args.forEachIndexed { index, argument ->
            val value = when (argument) {
                is TextArg.Literal -> argument.value
                is TextArg.Count -> argument.value.toString()
                is TextArg.Nested -> render(argument.text, templates)
            }
            rendered = rendered.replace("%${index + 1}\$s", value)
        }
        assertFalse("Unresolved placeholder in rendered ROM value: $rendered", PLACEHOLDER.containsMatchIn(rendered))
        return rendered
    }

    private fun readyReport(roms: List<String>) = CustomRomReport(
        stage = CustomRomStage.READY,
        packageVisibility = CustomRomPackageVisibility.FULL,
        detectedRoms = roms,
        propertyFindings = emptyList(),
        buildFindings = emptyList(),
        modificationFindings = emptyList(),
        packageFindings = emptyList(),
        serviceFindings = emptyList(),
        reflectionFindings = emptyList(),
        platformFileFindings = emptyList(),
        resourceInjectionFindings = emptyList(),
        recoveryScripts = emptyList(),
        policyFindings = emptyList(),
        overlayFindings = emptyList(),
        symbolFindings = emptyList(),
        nativeAvailable = true,
        propertyAreaAvailable = true,
        symbolScanAvailable = true,
        checkedPropertyCount = 0,
        checkedBuildFieldCount = 0,
        checkedModificationPropertyCount = 0,
        checkedPackageCount = 0,
        checkedServiceCount = 0,
        listedServiceCount = 0,
        methods = emptyList(),
    )

    private fun stringResources(localeDir: String): Map<String, String> {
        val file = locate("feature/customrom/ui/src/main/res/$localeDir/strings.xml")
        val factory = DocumentBuilderFactory.newInstance().apply {
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        }
        val nodes = factory.newDocumentBuilder().parse(file).getElementsByTagName("string")
        val templates = linkedMapOf<String, String>()
        for (index in 0 until nodes.length) {
            val element = nodes.item(index) as Element
            val name = element.getAttribute("name")
            assertTrue("Duplicate string resource $name in $localeDir", templates.put(name, element.textContent) == null)
        }
        return templates
    }

    private fun locate(relativePath: String): File {
        var directory = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (true) {
            val candidate = File(directory, relativePath)
            if (candidate.isFile) return candidate
            directory = directory.parentFile ?: error("Cannot locate $relativePath from ${System.getProperty("user.dir")}")
        }
    }

    private companion object {
        val PLACEHOLDER = Regex("%\\d+\\$[sd]")
    }
}
