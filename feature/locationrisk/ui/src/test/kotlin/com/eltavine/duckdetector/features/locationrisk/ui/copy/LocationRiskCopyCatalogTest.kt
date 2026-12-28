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
            val expected = expectedResourceId(key)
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

    private fun expectedResourceId(key: LocationRiskCopyKey): Int = when (key) {
        LocationRiskCopyKey.TITLE -> R.string.locationrisk_copy_title
        LocationRiskCopyKey.SUBTITLE -> R.string.locationrisk_copy_subtitle
        LocationRiskCopyKey.VERDICT_LOADING -> R.string.locationrisk_copy_verdict_loading
        LocationRiskCopyKey.VERDICT_FAILED -> R.string.locationrisk_copy_verdict_failed
        LocationRiskCopyKey.VERDICT_CONTRACT_MISMATCH -> R.string.locationrisk_copy_verdict_contract_mismatch
        LocationRiskCopyKey.VERDICT_CACHED_MOCK -> R.string.locationrisk_copy_verdict_cached_mock
        LocationRiskCopyKey.VERDICT_REFERENCE_PACKAGE -> R.string.locationrisk_copy_verdict_reference_package
        LocationRiskCopyKey.VERDICT_PARTIAL -> R.string.locationrisk_copy_verdict_partial
        LocationRiskCopyKey.VERDICT_NO_MISMATCH -> R.string.locationrisk_copy_verdict_no_mismatch
        LocationRiskCopyKey.VERDICT_NOT_EVALUATED -> R.string.locationrisk_copy_verdict_not_evaluated
        LocationRiskCopyKey.SUMMARY_FAILED -> R.string.locationrisk_copy_summary_failed
        LocationRiskCopyKey.SUMMARY_WARNING -> R.string.locationrisk_copy_summary_warning
        LocationRiskCopyKey.LABEL_FACT_LOCAL_CONTRACTS -> R.string.locationrisk_copy_label_fact_local_contracts
        LocationRiskCopyKey.LABEL_FACT_CACHED_MOCK_MARKS -> R.string.locationrisk_copy_label_fact_cached_mock_marks
        LocationRiskCopyKey.LABEL_FACT_REFERENCE_PACKAGE -> R.string.locationrisk_copy_label_fact_reference_package
        LocationRiskCopyKey.LABEL_FACT_CACHE_ACCESS -> R.string.locationrisk_copy_label_fact_cache_access
        LocationRiskCopyKey.DETAIL_CONTRACTS -> R.string.locationrisk_copy_detail_contracts
        LocationRiskCopyKey.DETAIL_CACHED_MOCK_MARKS -> R.string.locationrisk_copy_detail_cached_mock_marks
        LocationRiskCopyKey.DETAIL_REFERENCE_PACKAGE -> R.string.locationrisk_copy_detail_reference_package
        LocationRiskCopyKey.DETAIL_CACHE_ACCESS -> R.string.locationrisk_copy_detail_cache_access
        LocationRiskCopyKey.STATE_OBSERVED -> R.string.locationrisk_copy_state_observed
        LocationRiskCopyKey.STATE_NOT_OBSERVED -> R.string.locationrisk_copy_state_not_observed
        LocationRiskCopyKey.STATE_UNAVAILABLE -> R.string.locationrisk_copy_state_unavailable
        LocationRiskCopyKey.STATE_PERMISSION_LIMITED -> R.string.locationrisk_copy_state_permission_limited
        LocationRiskCopyKey.STATE_UNSUPPORTED -> R.string.locationrisk_copy_state_unsupported
        LocationRiskCopyKey.STATE_INCONCLUSIVE -> R.string.locationrisk_copy_state_inconclusive
        LocationRiskCopyKey.SECTION_CONTRACTS -> R.string.locationrisk_copy_section_contracts
        LocationRiskCopyKey.SECTION_CACHE -> R.string.locationrisk_copy_section_cache
        LocationRiskCopyKey.SECTION_PACKAGE -> R.string.locationrisk_copy_section_package
        LocationRiskCopyKey.SECTION_SCOPE -> R.string.locationrisk_copy_section_scope
        LocationRiskCopyKey.LABEL_CONTRACT_VALUES -> R.string.locationrisk_copy_label_contract_values
        LocationRiskCopyKey.LABEL_CONTRACT_OPTIONAL_FIELDS -> R.string.locationrisk_copy_label_contract_optional_fields
        LocationRiskCopyKey.LABEL_CONTRACT_RESET -> R.string.locationrisk_copy_label_contract_reset
        LocationRiskCopyKey.LABEL_CONTRACT_MOCK_FLAG -> R.string.locationrisk_copy_label_contract_mock_flag
        LocationRiskCopyKey.DETAIL_SYNTHETIC -> R.string.locationrisk_copy_detail_synthetic
        LocationRiskCopyKey.VALUE_NONE -> R.string.locationrisk_copy_value_none
        LocationRiskCopyKey.DETAIL_SETMOCK -> R.string.locationrisk_copy_detail_setmock
        LocationRiskCopyKey.DETAIL_SPACE_PREFIX -> R.string.locationrisk_copy_detail_space_prefix
        LocationRiskCopyKey.DETAIL_COMPOSE_THREE -> R.string.locationrisk_copy_detail_compose_three
        LocationRiskCopyKey.DETAIL_FAILURE_ACCESS_DENIED -> R.string.locationrisk_copy_detail_failure_access_denied
        LocationRiskCopyKey.DETAIL_FAILURE_PLATFORM -> R.string.locationrisk_copy_detail_failure_platform
        LocationRiskCopyKey.DETAIL_FAILURE_PROVIDER_ABSENT -> R.string.locationrisk_copy_detail_failure_provider_absent
        LocationRiskCopyKey.DETAIL_FAILURE_NO_CACHE -> R.string.locationrisk_copy_detail_failure_no_cache
        LocationRiskCopyKey.DETAIL_FAILURE_DISABLED_BY_USER -> R.string.locationrisk_copy_detail_failure_disabled_by_user
        LocationRiskCopyKey.LABEL_CACHE_COLLECTION -> R.string.locationrisk_copy_label_cache_collection
        LocationRiskCopyKey.ROW_SAMPLE_MOCK_MARKER -> R.string.locationrisk_copy_row_sample_mock_marker
        LocationRiskCopyKey.ROW_SAMPLE_FRESHNESS -> R.string.locationrisk_copy_row_sample_freshness
        LocationRiskCopyKey.PROVIDER_GPS -> R.string.locationrisk_copy_provider_gps
        LocationRiskCopyKey.PROVIDER_NETWORK -> R.string.locationrisk_copy_provider_network
        LocationRiskCopyKey.PROVIDER_PASSIVE -> R.string.locationrisk_copy_provider_passive
        LocationRiskCopyKey.PERMISSION_NONE -> R.string.locationrisk_copy_permission_none
        LocationRiskCopyKey.PERMISSION_APPROXIMATE -> R.string.locationrisk_copy_permission_approximate
        LocationRiskCopyKey.PERMISSION_PRECISE -> R.string.locationrisk_copy_permission_precise
        LocationRiskCopyKey.SWITCH_ON -> R.string.locationrisk_copy_switch_on
        LocationRiskCopyKey.SWITCH_OFF -> R.string.locationrisk_copy_switch_off
        LocationRiskCopyKey.SWITCH_UNKNOWN -> R.string.locationrisk_copy_switch_unknown
        LocationRiskCopyKey.AGE_RECENT -> R.string.locationrisk_copy_age_recent
        LocationRiskCopyKey.AGE_STALE -> R.string.locationrisk_copy_age_stale
        LocationRiskCopyKey.AGE_FUTURE -> R.string.locationrisk_copy_age_future
        LocationRiskCopyKey.AGE_UNKNOWN -> R.string.locationrisk_copy_age_unknown
        LocationRiskCopyKey.VALUE_NOT_SAMPLED -> R.string.locationrisk_copy_value_not_sampled
        LocationRiskCopyKey.DETAIL_CACHE_COLLECTION -> R.string.locationrisk_copy_detail_cache_collection
        LocationRiskCopyKey.DETAIL_SAMPLE -> R.string.locationrisk_copy_detail_sample
        LocationRiskCopyKey.DETAIL_FRESHNESS -> R.string.locationrisk_copy_detail_freshness
        LocationRiskCopyKey.LABEL_VIRTUAL_LOCATION_PACKAGE -> R.string.locationrisk_copy_label_virtual_location_package
        LocationRiskCopyKey.LABEL_PACKAGE_VISIBILITY -> R.string.locationrisk_copy_label_package_visibility
        LocationRiskCopyKey.DETAIL_VIRTUAL_LOCATION_PACKAGE -> R.string.locationrisk_copy_detail_virtual_location_package
        LocationRiskCopyKey.DETAIL_PACKAGE_VISIBILITY -> R.string.locationrisk_copy_detail_package_visibility
        LocationRiskCopyKey.LABEL_OBSERVATION_BOUNDARY -> R.string.locationrisk_copy_label_observation_boundary
        LocationRiskCopyKey.LABEL_LEGITIMATE_CONTEXTS -> R.string.locationrisk_copy_label_legitimate_contexts
        LocationRiskCopyKey.LABEL_DATA_BUDGET -> R.string.locationrisk_copy_label_data_budget
        LocationRiskCopyKey.DETAIL_OBSERVATION_BOUNDARY -> R.string.locationrisk_copy_detail_observation_boundary
        LocationRiskCopyKey.DETAIL_LEGITIMATE_CONTEXTS -> R.string.locationrisk_copy_detail_legitimate_contexts
        LocationRiskCopyKey.DETAIL_DATA_BUDGET -> R.string.locationrisk_copy_detail_data_budget
    }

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
