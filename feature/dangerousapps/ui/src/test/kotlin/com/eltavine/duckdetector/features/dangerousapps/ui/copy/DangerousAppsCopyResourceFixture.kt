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

package com.eltavine.duckdetector.features.dangerousapps.ui.copy

import com.eltavine.duckdetector.features.dangerousapps.presentation.copy.DangerousAppsCopyKey
import java.io.File

internal data class CopyPluralResource(val items: Map<String, String>)

internal data class CopyResources(
    val strings: Map<String, String>,
    val plurals: Map<String, CopyPluralResource>,
)

internal object DangerousAppsCopyResourceFixture {
    const val PREFIX = "dangerousapps_copy_"

    val otherLocales = listOf("ar", "ja", "ko", "pt-rBR", "th", "uk", "vi", "zh-rTW")

    val legacyKeys = setOf(
        "target_app_list_title",
        "target_app_list_summary",
        "target_app_list_targets",
        "target_app_list_categories",
        "target_app_list_close",
        "target_app_list_view",
        "target_app_list_overview",
        "dangerousapps_section_packages",
        "dangerousapps_section_context",
        "dangerousapps_section_package_history",
        "dangerousapps_no_package_hits",
        "dangerousapps_section_impact",
        "dangerousapps_section_detection_methods",
    )

    /** Keys whose source English value and placeholders were identical to a shared legacy resource. */
    val carriedTranslationKeys = listOf(
        "dialog_title",
        "dialog_summary",
        "fact_targets",
        "fact_categories",
        "dialog_close",
        "dialog_overview",
        "section_packages",
        "section_scan",
        "section_history",
        "no_package_hits",
        "section_impact",
        "section_methods",
    )

    fun load(locale: String): CopyResources = parse(resourceFile(locale))

    fun resourceName(key: DangerousAppsCopyKey): String = PREFIX + key.name.lowercase()

    private fun resourceFile(locale: String): File {
        val relative = "feature/dangerousapps/ui/src/main/res/$locale/strings.xml"
        var candidate: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val visited = mutableSetOf<File>()
        while (candidate != null && visited.add(candidate)) {
            val rooted = File(candidate, relative)
            if (rooted.isFile) return rooted
            if (candidate.name == "ui" && candidate.parentFile?.name == "dangerousapps") {
                val moduleLocal = File(candidate, "src/main/res/$locale/strings.xml")
                if (moduleLocal.isFile) return moduleLocal
            }
            candidate = candidate.parentFile
        }
        error("Cannot locate $relative from user.dir=${System.getProperty("user.dir")}")
    }

    private fun parse(file: File): CopyResources {
        val xml = file.readText()
        val plurals = PLURAL.findAll(xml).associate { match ->
            val items = ITEM.findAll(match.groupValues[2]).associate { it.groupValues[1] to it.groupValues[2] }
            match.groupValues[1] to CopyPluralResource(items)
        }
        val strings = STRING.findAll(xml).associate { it.groupValues[1] to it.groupValues[2] }
        return CopyResources(strings, plurals)
    }

    private val STRING = Regex("""<string\s+name="([^"]+)"[^>]*>(.*?)</string>""", RegexOption.DOT_MATCHES_ALL)
    private val PLURAL = Regex("""<plurals\s+name="([^"]+)"[^>]*>(.*?)</plurals>""", RegexOption.DOT_MATCHES_ALL)
    private val ITEM = Regex("""<item\s+quantity="([^"]+)"[^>]*>(.*?)</item>""", RegexOption.DOT_MATCHES_ALL)
}
