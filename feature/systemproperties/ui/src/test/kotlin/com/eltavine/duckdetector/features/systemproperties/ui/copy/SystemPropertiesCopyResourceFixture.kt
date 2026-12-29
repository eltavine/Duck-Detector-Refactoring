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

package com.eltavine.duckdetector.features.systemproperties.ui.copy

import java.io.File

internal data class CopyPluralResource(val items: Map<String, String>)

internal data class CopyResources(
    val strings: Map<String, String>,
    val plurals: Map<String, CopyPluralResource>,
)

internal object SystemPropertiesCopyResourceFixture {
    const val PREFIX = "systemproperties_copy_"

    val otherLocales = listOf("ar", "ja", "ko", "pt-rBR", "th", "uk", "vi", "zh-rTW")

    val legacyKeys = setOf(
        "systemproperties_section_security_runtime",
        "systemproperties_section_verified_boot",
        "systemproperties_section_build_profile",
        "systemproperties_section_source_consistency",
        "systemproperties_section_cross_check_rules",
        "systemproperties_section_device_info",
        "systemproperties_section_impact",
        "systemproperties_section_detection_methods",
        "systemproperties_section_scan_summary",
    )

    /** Keys whose source English value and placeholders matched an existing legacy resource exactly. */
    val carriedTranslationKeys = listOf(
        "impact_api_mismatch", "impact_caveat", "impact_clear", "impact_cross_check",
        "impact_loading", "impact_raw_hole", "method_detail_build", "method_detail_getprop",
        "method_detail_jvm", "method_detail_native_libc", "method_detail_raw_boot",
        "method_detail_reflection", "method_detail_source", "section_build_profile",
        "section_cross_check_rules", "section_detection_methods", "section_device_info",
        "section_impact", "section_scan_summary", "section_security_runtime",
        "section_source_consistency", "section_verified_boot", "title",
    )

    /** Legacy resources use the English product name for this section in every locale. */
    val sameAsEnglishAllowed = setOf("section_verified_boot")

    fun load(locale: String): CopyResources = parse(resourceFile(locale))

    private fun resourceFile(locale: String): File {
        val relative = "feature/systemproperties/ui/src/main/res/$locale/strings.xml"
        var candidate: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val visited = mutableSetOf<File>()
        while (candidate != null && visited.add(candidate)) {
            val rooted = File(candidate, relative)
            if (rooted.isFile) return rooted
            if (candidate.name == "ui" && candidate.parentFile?.name == "systemproperties") {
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
            val items = ITEM.findAll(match.groupValues[2]).associate {
                it.groupValues[1] to it.groupValues[2]
            }
            match.groupValues[1] to CopyPluralResource(items)
        }
        val strings = STRING.findAll(xml).associate { it.groupValues[1] to it.groupValues[2] }
        return CopyResources(strings, plurals)
    }

    private val STRING = Regex("""<string\s+name="([^"]+)"[^>]*>(.*?)</string>""", RegexOption.DOT_MATCHES_ALL)
    private val PLURAL = Regex("""<plurals\s+name="([^"]+)"[^>]*>(.*?)</plurals>""", RegexOption.DOT_MATCHES_ALL)
    private val ITEM = Regex("""<item\s+quantity="([^"]+)"[^>]*>(.*?)</item>""", RegexOption.DOT_MATCHES_ALL)
}
