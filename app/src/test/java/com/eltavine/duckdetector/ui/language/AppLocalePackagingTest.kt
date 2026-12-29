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

package com.eltavine.duckdetector.ui.language

import com.eltavine.duckdetector.features.settings.presentation.model.AppLanguage
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class AppLocalePackagingTest {
    @Test
    fun packagedLocaleFiltersMatchLocaleConfigAndSelectableLanguages() {
        val filters = readPackagedLocaleFilters()
        val configuredTags = readLocaleConfigTags()
        val selectableTags = AppLanguage.entries.mapNotNull { it.tag }.toSet()

        assertEquals("Duplicate locale filters: $filters", filters.size, filters.toSet().size)
        assertEquals(selectableTags, configuredTags)
        assertEquals(selectableTags, filters.map(::bcp47Tag).toSet())
    }

    private fun readPackagedLocaleFilters(): List<String> =
        projectFile("locale_filters.txt").readLines()
            .map(String::trim)
            .filter { it.isNotEmpty() && !it.startsWith("#") }

    private fun readLocaleConfigTags(): Set<String> {
        val document = DocumentBuilderFactory.newInstance().newDocumentBuilder()
            .parse(projectFile("src/main/res/xml/locales_config.xml"))
        val locales = document.getElementsByTagName("locale")
        return buildSet {
            for (index in 0 until locales.length) {
                add(locales.item(index).attributes.getNamedItem("android:name").nodeValue)
            }
        }
    }

    private fun bcp47Tag(qualifier: String): String {
        val region = localeWithRegion.matchEntire(qualifier)
        if (region != null) return "${region.groupValues[1]}-${region.groupValues[2]}"
        require(languageOnly.matches(qualifier)) { "Unsupported locale qualifier: $qualifier" }
        return qualifier
    }

    private fun projectFile(relative: String): File =
        listOf(File(relative), File("app/$relative")).firstOrNull(File::isFile)
            ?: error("Cannot find $relative from ${File(".").absolutePath}")

    private companion object {
        val localeWithRegion = Regex("([a-z]{2,3})-r([A-Z]{2})")
        val languageOnly = Regex("[a-z]{2,3}")
    }
}
