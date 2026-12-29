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

import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardCopyKey
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

/** Reads dashboard Android string resources directly so parity and rendering tests stay JVM-only. */
internal object DashboardCopyTestResources {
    const val DEFAULT_LOCALE = "values"
    const val SIMPLIFIED_CHINESE = "values-zh-rCN"

    val carriedLocaleDirs: List<String> = listOf(
        "values-ar",
        "values-ja",
        "values-ko",
        "values-pt-rBR",
        "values-th",
        "values-uk",
        "values-vi",
        "values-zh-rTW",
    )

    fun resourceName(key: DashboardCopyKey): String = "dashboard_copy_${key.name.lowercase()}"

    fun repositoryFile(relativePath: String): File {
        var directory: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (directory != null) {
            val candidate = File(directory, relativePath)
            if (candidate.exists()) return candidate
            directory = directory.parentFile
        }
        error("Cannot locate repository file $relativePath")
    }

    fun resourceFile(localeDir: String): File {
        var directory: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (directory != null) {
            val candidate = File(directory, "feature/dashboard/ui/src/main/res/$localeDir/strings.xml")
            if (candidate.isFile) return candidate
            directory = directory.parentFile
        }
        error("Cannot locate dashboard resources for $localeDir")
    }

    fun rawText(localeDir: String): String = resourceFile(localeDir).readText()

    fun stringTemplates(localeDir: String): Map<String, String> {
        val factory = DocumentBuilderFactory.newInstance().apply {
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        }
        val document = factory.newDocumentBuilder().parse(resourceFile(localeDir))
        val result = linkedMapOf<String, String>()
        val resources = document.documentElement
        var node = resources.firstChild
        while (node != null) {
            if (node is Element && node.tagName == "string") {
                val name = node.getAttribute("name")
                check(result.put(name, decodeAndroidEscapes(node.textContent)) == null) {
                    "Duplicate string resource $name in $localeDir"
                }
            }
            node = node.nextSibling
        }
        return result
    }

    fun decodeAndroidEscapes(raw: String): String = buildString {
        var index = 0
        while (index < raw.length) {
            val character = raw[index]
            if (character == '\\' && index + 1 < raw.length) {
                when (val next = raw[index + 1]) {
                    'n' -> append('\n')
                    't' -> append('\t')
                    '\\' -> append('\\')
                    '\'' -> append('\'')
                    '"' -> append('"')
                    else -> {
                        append(character)
                        append(next)
                    }
                }
                index += 2
            } else {
                append(character)
                index += 1
            }
        }
    }
}
