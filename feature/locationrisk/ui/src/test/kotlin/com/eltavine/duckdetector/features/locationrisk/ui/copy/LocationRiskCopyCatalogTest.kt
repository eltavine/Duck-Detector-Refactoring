package com.eltavine.duckdetector.features.locationrisk.ui.copy

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.locationrisk.presentation.copy.LocationRiskCopyKey
import com.eltavine.duckdetector.features.locationrisk.ui.R
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

class LocationRiskCopyCatalogTest {
    @Test fun catalogBindsEveryCopyKeyToItsOwnFeatureStringResource() {
        assertEquals(LocationRiskCopyKey.entries.toSet(), LocationRiskCopyCatalog.keys)
        assertEquals(LocationRiskCopyKey.entries.size, LocationRiskCopyCatalog.size)
        val resourceIds = mutableListOf<Int>()
        for (key in LocationRiskCopyKey.entries) {
            val entry = LocationRiskCopyCatalog[key]
            assertNotNull("Missing copy binding for $key", entry)
            assertTrue("$key must bind to a string resource", entry is CopyEntry.Text)
            val id = (entry as CopyEntry.Text).resourceId
            assertTrue("$key must have a nonzero resource id", id != 0)
            val expected = R.string::class.java
                .getField("locationrisk_copy_${key.name.lowercase()}")
                .getInt(null)
            assertEquals("$key bound to the wrong resource", expected, id)
            resourceIds += id
        }
        assertEquals(resourceIds.size, resourceIds.toSet().size)
        assertEquals(74, resourceIds.size)
    }

    @Test fun defaultAndSimplifiedChineseDefineExactlyAllKeysWithPluralsNotMistypedAsStrings() {
        val default = copyStrings("values")
        val chinese = copyStrings("values-zh-rCN")
        val expected = LocationRiskCopyKey.entries.map(::resourceName).toSet()
        assertEquals(expected, default.keys)
        assertEquals(expected, chinese.keys)
        assertTrue(copyPlurals("values").isEmpty())
        assertTrue(copyPlurals("values-zh-rCN").isEmpty())
    }

    @Test fun defaultAndChinesePlaceholdersArePositionalStringsWithExpectedArity() {
        val default = copyStrings("values")
        val chinese = copyStrings("values-zh-rCN")
        for (key in LocationRiskCopyKey.entries) {
            val name = resourceName(key)
            val expectedArity = EXPECTED_ARITY[key] ?: 0
            val expectedTokens = (1..expectedArity).map { "%$it\$s" }
            for ((locale, values) in listOf("values" to default, "values-zh-rCN" to chinese)) {
                val value = values.getValue(name)
                assertTrue("$locale/$name must not be blank", value.isNotBlank())
                assertEquals("$locale/$name placeholder positions", expectedTokens, placeholders(name, value))
            }
        }
    }

    @Test fun everyTranslatedLocaleReusesOnlyValidKeysAndMatchingPlaceholderPositions() {
        val default = copyStrings("values")
        val expectedNames = LocationRiskCopyKey.entries.map(::resourceName).toSet()
        val translated = mapOf(
            "values-ar" to 37,
            "values-ja" to 37,
            "values-ko" to 37,
            "values-pt-rBR" to 37,
            "values-th" to 37,
            "values-uk" to 37,
            "values-vi" to 37,
            "values-zh-rTW" to 37,
        )
        for ((locale, expectedCount) in translated) {
            val values = copyStrings(locale)
            assertEquals("$locale copied translation count", expectedCount, values.size)
            assertTrue("$locale contains an unknown copy key", expectedNames.containsAll(values.keys))
            assertTrue("$locale contains mistyped plurals", copyPlurals(locale).isEmpty())
            for ((name, value) in values) {
                assertTrue("$locale/$name must not be blank", value.isNotBlank())
                assertEquals(
                    "$locale/$name placeholder positions differ from English",
                    placeholders(name, default.getValue(name)),
                    placeholders(name, value),
                )
            }
        }
    }

    private fun resourceName(key: LocationRiskCopyKey): String = "locationrisk_copy_${key.name.lowercase()}"

    private fun placeholders(name: String, value: String): List<String> {
        val found = FORMAT.findAll(value).map { it.value }.toList()
        val remainder = FORMAT.replace(value, "")
        assertFalse("$name contains an unpositioned or unsupported format specifier", remainder.contains('%'))
        return found
    }

    private fun copyStrings(locale: String): Map<String, String> {
        val result = linkedMapOf<String, String>()
        val elements = resourceFile(locale).documentElement.getElementsByTagName("string")
        for (index in 0 until elements.length) {
            val element = elements.item(index) as Element
            val name = element.getAttribute("name")
            if (!name.startsWith(COPY_PREFIX)) continue
            assertFalse("Duplicate resource $name in $locale", result.containsKey(name))
            result[name] = element.textContent
        }
        return result
    }

    private fun copyPlurals(locale: String): List<String> {
        val elements = resourceFile(locale).documentElement.getElementsByTagName("plurals")
        return (0 until elements.length).map { (elements.item(it) as Element).getAttribute("name") }
            .filter { it.startsWith(COPY_PREFIX) }
    }

    private fun resourceFile(locale: String): File {
        var directory: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val relativePaths = listOf(
            "src/main/res/$locale/strings.xml",
            "ui/src/main/res/$locale/strings.xml",
            "feature/locationrisk/ui/src/main/res/$locale/strings.xml",
        )
        while (directory != null) {
            for (relative in relativePaths) {
                val candidate = File(directory, relative)
                if (candidate.isFile) {
                    return candidate
                }
            }
            directory = directory.parentFile
        }
        error("Cannot locate locationrisk $locale strings.xml from ${System.getProperty("user.dir")}")
    }

    private val File.documentElement: Element
        get() = DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = false
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        }.newDocumentBuilder().parse(this).documentElement

    private companion object {
        const val COPY_PREFIX = "locationrisk_copy_"
        val FORMAT = Regex("""%(\d+)\$[a-z]""")
        val EXPECTED_ARITY = mapOf(
            LocationRiskCopyKey.DETAIL_SYNTHETIC to 1,
            LocationRiskCopyKey.DETAIL_SPACE_PREFIX to 1,
            LocationRiskCopyKey.DETAIL_COMPOSE_THREE to 3,
            LocationRiskCopyKey.ROW_SAMPLE_MOCK_MARKER to 1,
            LocationRiskCopyKey.ROW_SAMPLE_FRESHNESS to 1,
            LocationRiskCopyKey.DETAIL_CACHE_COLLECTION to 4,
            LocationRiskCopyKey.DETAIL_SAMPLE to 2,
            LocationRiskCopyKey.DETAIL_FRESHNESS to 2,
            LocationRiskCopyKey.DETAIL_VIRTUAL_LOCATION_PACKAGE to 2,
            LocationRiskCopyKey.DETAIL_PACKAGE_VISIBILITY to 1,
        )
    }
}
