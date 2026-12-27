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

package com.eltavine.duckdetector.features.zygisk.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskCardCopy
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

internal fun collectKeys(text: UiText, into: MutableSet<ZygiskCopyKey>) {
    when (text) {
        is UiText.Literal -> Unit
        is UiText.Message -> {
            into += text.key as ZygiskCopyKey
            text.args.forEach { collectArgKeys(it, into) }
        }
        is UiText.Plural -> {
            into += text.key as ZygiskCopyKey
            text.args.forEach { collectArgKeys(it, into) }
        }
    }
}

private fun collectArgKeys(arg: TextArg, into: MutableSet<ZygiskCopyKey>) {
    when (arg) {
        is TextArg.Literal, is TextArg.Count -> Unit
        is TextArg.Nested -> collectKeys(arg.text, into)
    }
}

internal fun ZygiskCardCopy.allKeys(): Set<ZygiskCopyKey> = mutableSetOf<ZygiskCopyKey>().also { keys ->
    listOf(
        title, subtitle, verdict, summary,
        securityStateSectionTitle, impactSectionTitle, detectionMethodsSectionTitle,
        signalsSectionTitle, referencesSectionTitle,
    ).forEach { collectKeys(it, keys) }
    headerFacts.forEach { fact ->
        collectKeys(fact.label, keys)
        collectKeys(fact.value, keys)
    }
    (stateRows + methodRows + signalRows).forEach { row ->
        collectKeys(row.label, keys)
        collectKeys(row.value, keys)
        row.detail.forEach { collectKeys(it, keys) }
    }
    impactItems.forEach { collectKeys(it.text, keys) }
    references.forEach { collectKeys(it, keys) }
}

/** Renders typed copy through the feature's real default English resources. */
internal class ZygiskEnglishResources private constructor(
    private val strings: Map<String, String>,
    private val plurals: Map<String, Map<String, String>>,
) {
    fun render(text: UiText): String = when (text) {
        is UiText.Literal -> text.value
        is UiText.Message -> format(template(text.key), text.args)
        is UiText.Plural -> {
            val entries = plurals[resourceName(text.key)] ?: error("Missing plurals ${text.key}")
            val quantity = if (text.count == 1L) "one" else "other"
            format(entries[quantity] ?: error("Missing $quantity for ${text.key}"), text.args)
        }
    }

    private fun template(key: Any): String = strings[resourceName(key)] ?: error("Missing string $key")

    private fun resourceName(key: Any): String = "zygisk_copy_${(key as ZygiskCopyKey).name.lowercase()}"

    private fun format(template: String, args: List<TextArg>): String =
        Regex("""%(\d+)\${'$'}s""").replace(template) { match ->
            when (val arg = args[match.groupValues[1].toInt() - 1]) {
                is TextArg.Literal -> arg.value
                is TextArg.Count -> arg.value.toString()
                is TextArg.Nested -> render(arg.text)
            }
        }

    companion object {
        fun load(): ZygiskEnglishResources {
            val factory = DocumentBuilderFactory.newInstance()
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            val document = factory.newDocumentBuilder().parse(locate())
            val strings = mutableMapOf<String, String>()
            val plurals = mutableMapOf<String, MutableMap<String, String>>()
            val topLevel = document.documentElement.childNodes
            for (index in 0 until topLevel.length) {
                when (val element = topLevel.item(index) as? Element) {
                    null -> Unit
                    else -> when (element.tagName) {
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
            }
            return ZygiskEnglishResources(strings, plurals)
        }

        private fun locate(): File {
            var directory: File? = File(System.getProperty("user.dir")).absoluteFile
            while (directory != null) {
                val candidate = File(directory, "feature/zygisk/ui/src/main/res/values/strings.xml")
                if (candidate.isFile) return candidate
                directory = directory.parentFile
            }
            error("Cannot locate Zygisk English string resources")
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
