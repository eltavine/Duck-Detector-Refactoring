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

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.customrom.presentation.copy.CustomRomCopyKey
import com.eltavine.duckdetector.features.customrom.ui.R

/** Binds every custom ROM copy key to one of the feature's own Android resources. */
val CustomRomCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.from(CustomRomCopyKey.entries) { key ->
    when (key) {
        CustomRomCopyKey.TITLE -> CopyEntry.Text(R.string.customrom_copy_title)
        CustomRomCopyKey.SUBTITLE_LOADING -> CopyEntry.Text(R.string.customrom_copy_subtitle_loading)
        CustomRomCopyKey.SUBTITLE_FAILED -> CopyEntry.Text(R.string.customrom_copy_subtitle_failed)
        CustomRomCopyKey.SUBTITLE_READY_FULL -> CopyEntry.Text(R.string.customrom_copy_subtitle_ready_full)
        CustomRomCopyKey.SUBTITLE_READY_NO_MOD -> CopyEntry.Text(R.string.customrom_copy_subtitle_ready_no_mod)
        CustomRomCopyKey.VERDICT_LOADING -> CopyEntry.Text(R.string.customrom_copy_verdict_loading)
        CustomRomCopyKey.VERDICT_FAILED -> CopyEntry.Text(R.string.customrom_copy_verdict_failed)
        CustomRomCopyKey.VERDICT_ROM_SINGLE -> CopyEntry.Text(R.string.customrom_copy_verdict_rom_single)
        CustomRomCopyKey.VERDICT_ROM_MULTIPLE -> CopyEntry.Text(R.string.customrom_copy_verdict_rom_multiple)
        CustomRomCopyKey.VERDICT_DETECTED -> CopyEntry.Text(R.string.customrom_copy_verdict_detected)
        CustomRomCopyKey.VERDICT_JOINED -> CopyEntry.Text(R.string.customrom_copy_verdict_joined)
        CustomRomCopyKey.VERDICT_REDUCED -> CopyEntry.Text(R.string.customrom_copy_verdict_reduced)
        CustomRomCopyKey.VERDICT_NO_SIGNATURES -> CopyEntry.Text(R.string.customrom_copy_verdict_no_signatures)
        CustomRomCopyKey.SUMMARY_LOADING -> CopyEntry.Text(R.string.customrom_copy_summary_loading)
        CustomRomCopyKey.SUMMARY_FAILED -> CopyEntry.Text(R.string.customrom_copy_summary_failed)
        CustomRomCopyKey.SUMMARY_DETECTED -> CopyEntry.Text(R.string.customrom_copy_summary_detected)
        CustomRomCopyKey.SUMMARY_NATIVE_UNAVAILABLE -> CopyEntry.Text(R.string.customrom_copy_summary_native_unavailable)
        CustomRomCopyKey.SUMMARY_REDUCED_COVERAGE -> CopyEntry.Text(R.string.customrom_copy_summary_reduced_coverage)
        CustomRomCopyKey.SUMMARY_CLEAN -> CopyEntry.Text(R.string.customrom_copy_summary_clean)
        CustomRomCopyKey.LABEL_ROMS -> CopyEntry.Text(R.string.customrom_copy_label_roms)
        CustomRomCopyKey.LABEL_BUILD -> CopyEntry.Text(R.string.customrom_copy_label_build)
        CustomRomCopyKey.LABEL_RUNTIME -> CopyEntry.Text(R.string.customrom_copy_label_runtime)
        CustomRomCopyKey.LABEL_NATIVE -> CopyEntry.Text(R.string.customrom_copy_label_native)
        CustomRomCopyKey.VALUE_PENDING -> CopyEntry.Text(R.string.customrom_copy_value_pending)
        CustomRomCopyKey.VALUE_ERROR -> CopyEntry.Text(R.string.customrom_copy_value_error)
        CustomRomCopyKey.VALUE_NONE -> CopyEntry.Text(R.string.customrom_copy_value_none)
        CustomRomCopyKey.VALUE_UNAVAILABLE -> CopyEntry.Text(R.string.customrom_copy_value_unavailable)
        CustomRomCopyKey.VALUE_NA -> CopyEntry.Text(R.string.customrom_copy_value_na)
        CustomRomCopyKey.VALUE_SCOPED -> CopyEntry.Text(R.string.customrom_copy_value_scoped)
        CustomRomCopyKey.VALUE_CLEAN -> CopyEntry.Text(R.string.customrom_copy_value_clean)
        CustomRomCopyKey.VALUE_UNSUPPORTED -> CopyEntry.Text(R.string.customrom_copy_value_unsupported)
        CustomRomCopyKey.VALUE_LOADED -> CopyEntry.Text(R.string.customrom_copy_value_loaded)
        CustomRomCopyKey.VALUE_CUSTOM_ROM -> CopyEntry.Text(R.string.customrom_copy_value_custom_rom)
        CustomRomCopyKey.VALUE_ROM_OVERFLOW -> CopyEntry.Text(R.string.customrom_copy_value_rom_overflow)
        CustomRomCopyKey.VALUE_LAYOUT_ERROR -> CopyEntry.Text(R.string.customrom_copy_value_layout_error)
        CustomRomCopyKey.VALUE_PARTIAL_COVERAGE -> CopyEntry.Text(R.string.customrom_copy_value_partial_coverage)
        CustomRomCopyKey.VALUE_CONSTANTS_FOUND -> CopyEntry.Text(R.string.customrom_copy_value_constants_found)
        CustomRomCopyKey.TEXT_IMPACT_GATHERING -> CopyEntry.Text(R.string.customrom_copy_text_impact_gathering)
        CustomRomCopyKey.TEXT_IMPACT_FAILED_FALLBACK -> CopyEntry.Text(R.string.customrom_copy_text_impact_failed_fallback)
        CustomRomCopyKey.TEXT_IMPACT_AFTERMARKET -> CopyEntry.Text(R.string.customrom_copy_text_impact_aftermarket)
        CustomRomCopyKey.TEXT_IMPACT_ATTESTATION -> CopyEntry.Text(R.string.customrom_copy_text_impact_attestation)
        CustomRomCopyKey.TEXT_IMPACT_NOT_PROOF -> CopyEntry.Text(R.string.customrom_copy_text_impact_not_proof)
        CustomRomCopyKey.TEXT_IMPACT_NATIVE_UNAVAILABLE -> CopyEntry.Text(R.string.customrom_copy_text_impact_native_unavailable)
        CustomRomCopyKey.TEXT_IMPACT_REDUCED_COVERAGE -> CopyEntry.Text(R.string.customrom_copy_text_impact_reduced_coverage)
        CustomRomCopyKey.TEXT_IMPACT_NO_COMMON_TRACES -> CopyEntry.Text(R.string.customrom_copy_text_impact_no_common_traces)
        CustomRomCopyKey.TEXT_IMPACT_ABSENCE_NOT_PROOF -> CopyEntry.Text(R.string.customrom_copy_text_impact_absence_not_proof)
        CustomRomCopyKey.TEXT_IMPACT_PACKAGE_SCOPED -> CopyEntry.Text(R.string.customrom_copy_text_impact_package_scoped)
        CustomRomCopyKey.TEXT_IMPACT_PACKAGE_UNAVAILABLE -> CopyEntry.Text(R.string.customrom_copy_text_impact_package_unavailable)
        CustomRomCopyKey.LABEL_SYSTEM_PROPERTIES -> CopyEntry.Text(R.string.customrom_copy_label_system_properties)
        CustomRomCopyKey.LABEL_BUILD_FIELDS -> CopyEntry.Text(R.string.customrom_copy_label_build_fields)
        CustomRomCopyKey.LABEL_MODIFICATION -> CopyEntry.Text(R.string.customrom_copy_label_modification)
        CustomRomCopyKey.LABEL_PACKAGES -> CopyEntry.Text(R.string.customrom_copy_label_packages)
        CustomRomCopyKey.LABEL_SERVICES -> CopyEntry.Text(R.string.customrom_copy_label_services)
        CustomRomCopyKey.LABEL_REFLECTION -> CopyEntry.Text(R.string.customrom_copy_label_reflection)
        CustomRomCopyKey.LABEL_RESOURCE_MAPS -> CopyEntry.Text(R.string.customrom_copy_label_resource_maps)
        CustomRomCopyKey.LABEL_PLATFORM_FILES -> CopyEntry.Text(R.string.customrom_copy_label_platform_files)
        CustomRomCopyKey.LABEL_RECOVERY_SCRIPTS -> CopyEntry.Text(R.string.customrom_copy_label_recovery_scripts)
        CustomRomCopyKey.LABEL_SELINUX_POLICY -> CopyEntry.Text(R.string.customrom_copy_label_selinux_policy)
        CustomRomCopyKey.LABEL_NATIVE_SYMBOLS -> CopyEntry.Text(R.string.customrom_copy_label_native_symbols)
        CustomRomCopyKey.LABEL_PRODUCT_OVERLAYS -> CopyEntry.Text(R.string.customrom_copy_label_product_overlays)
        CustomRomCopyKey.DETAIL_MODIFICATION_UNAVAILABLE -> CopyEntry.Text(R.string.customrom_copy_detail_modification_unavailable)
        CustomRomCopyKey.DETAIL_PACKAGE_SCOPED -> CopyEntry.Text(R.string.customrom_copy_detail_package_scoped)
        CustomRomCopyKey.DETAIL_PACKAGE_UNAVAILABLE -> CopyEntry.Text(R.string.customrom_copy_detail_package_unavailable)
        CustomRomCopyKey.DETAIL_SERVICES_LISTED -> CopyEntry.Text(R.string.customrom_copy_detail_services_listed)
        CustomRomCopyKey.DETAIL_SERVICES_UNAVAILABLE -> CopyEntry.Text(R.string.customrom_copy_detail_services_unavailable)
        CustomRomCopyKey.DETAIL_NATIVE_FRAMEWORK_UNAVAILABLE -> CopyEntry.Text(R.string.customrom_copy_detail_native_framework_unavailable)
        CustomRomCopyKey.DETAIL_SYMBOLS_UNSUPPORTED -> CopyEntry.Text(R.string.customrom_copy_detail_symbols_unsupported)
        CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION -> CopyEntry.Text(R.string.customrom_copy_detail_clean_modification)
        CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION_COUNT -> CopyEntry.Text(R.string.customrom_copy_detail_clean_modification_count)
        CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION_NAMES_CONTEXTS -> CopyEntry.Text(R.string.customrom_copy_detail_clean_modification_names_contexts)
        CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION_COUNT_CONTEXTS -> CopyEntry.Text(R.string.customrom_copy_detail_clean_modification_count_contexts)
        CustomRomCopyKey.DETAIL_METHOD_FIELD_EQUALS -> CopyEntry.Text(R.string.customrom_copy_detail_method_field_equals)
        CustomRomCopyKey.DETAIL_METHOD_COLON -> CopyEntry.Text(R.string.customrom_copy_detail_method_colon)
        CustomRomCopyKey.DETAIL_METHOD_SCRIPT -> CopyEntry.Text(R.string.customrom_copy_detail_method_script)
        CustomRomCopyKey.DETAIL_METHOD_MODIFICATION_FINDING -> CopyEntry.Text(R.string.customrom_copy_detail_method_modification_finding)
        CustomRomCopyKey.DETAIL_METHOD_MODIFICATION_UNVALIDATED -> CopyEntry.Text(R.string.customrom_copy_detail_method_modification_unvalidated)
        CustomRomCopyKey.DETAIL_METHOD_MODIFICATION_COVERAGE_ERROR -> CopyEntry.Text(R.string.customrom_copy_detail_method_modification_coverage_error)
        CustomRomCopyKey.DETAIL_METHOD_MODIFICATION_OVERLAP -> CopyEntry.Text(R.string.customrom_copy_detail_method_modification_overlap)
        CustomRomCopyKey.DETAIL_METHOD_SERVICES_LISTED -> CopyEntry.Text(R.string.customrom_copy_detail_method_services_listed)
        CustomRomCopyKey.DETAIL_METHOD_SERVICES_UNAVAILABLE -> CopyEntry.Text(R.string.customrom_copy_detail_method_services_unavailable)
        CustomRomCopyKey.DETAIL_METHOD_PACKAGE_SCOPED -> CopyEntry.Text(R.string.customrom_copy_detail_method_package_scoped)
        CustomRomCopyKey.DETAIL_METHOD_PACKAGE_UNKNOWN -> CopyEntry.Text(R.string.customrom_copy_detail_method_package_unknown)
        CustomRomCopyKey.DETAIL_METHOD_NATIVE_FRAMEWORK_UNAVAILABLE -> CopyEntry.Text(R.string.customrom_copy_detail_method_native_framework_unavailable)
        CustomRomCopyKey.LABEL_PROPERTIES_CHECKED -> CopyEntry.Text(R.string.customrom_copy_label_properties_checked)
        CustomRomCopyKey.LABEL_BUILD_FIELDS_CHECKED -> CopyEntry.Text(R.string.customrom_copy_label_build_fields_checked)
        CustomRomCopyKey.LABEL_MODIFICATION_PROPS_CHECKED -> CopyEntry.Text(R.string.customrom_copy_label_modification_props_checked)
        CustomRomCopyKey.LABEL_PROP_AREA_CONTEXTS -> CopyEntry.Text(R.string.customrom_copy_label_prop_area_contexts)
        CustomRomCopyKey.LABEL_PROP_AREA_ANOMALIES -> CopyEntry.Text(R.string.customrom_copy_label_prop_area_anomalies)
        CustomRomCopyKey.LABEL_PROP_ITEM_ANOMALIES -> CopyEntry.Text(R.string.customrom_copy_label_prop_item_anomalies)
        CustomRomCopyKey.LABEL_PACKAGES_CHECKED -> CopyEntry.Text(R.string.customrom_copy_label_packages_checked)
        CustomRomCopyKey.LABEL_PACKAGE_VISIBILITY -> CopyEntry.Text(R.string.customrom_copy_label_package_visibility)
        CustomRomCopyKey.LABEL_NAMED_SERVICES_CHECKED -> CopyEntry.Text(R.string.customrom_copy_label_named_services_checked)
        CustomRomCopyKey.LABEL_SERVICES_LISTED -> CopyEntry.Text(R.string.customrom_copy_label_services_listed)
        CustomRomCopyKey.LABEL_NATIVE_LIBRARY -> CopyEntry.Text(R.string.customrom_copy_label_native_library)
        CustomRomCopyKey.VALUE_FULL -> CopyEntry.Text(R.string.customrom_copy_value_full)
        CustomRomCopyKey.VALUE_UNKNOWN -> CopyEntry.Text(R.string.customrom_copy_value_unknown)
        CustomRomCopyKey.LABEL_METHOD_PROPERTY_SCAN -> CopyEntry.Text(R.string.customrom_copy_label_method_property_scan)
        CustomRomCopyKey.LABEL_METHOD_BUILD_FIELD_SCAN -> CopyEntry.Text(R.string.customrom_copy_label_method_build_field_scan)
        CustomRomCopyKey.LABEL_METHOD_MODIFICATION_SCAN -> CopyEntry.Text(R.string.customrom_copy_label_method_modification_scan)
        CustomRomCopyKey.LABEL_METHOD_PACKAGE_SCAN -> CopyEntry.Text(R.string.customrom_copy_label_method_package_scan)
        CustomRomCopyKey.LABEL_METHOD_SERVICE_SCAN -> CopyEntry.Text(R.string.customrom_copy_label_method_service_scan)
        CustomRomCopyKey.LABEL_METHOD_REFLECTION_SCAN -> CopyEntry.Text(R.string.customrom_copy_label_method_reflection_scan)
        CustomRomCopyKey.LABEL_METHOD_MAPS_INJECTION -> CopyEntry.Text(R.string.customrom_copy_label_method_maps_injection)
        CustomRomCopyKey.LABEL_METHOD_NATIVE_FILES -> CopyEntry.Text(R.string.customrom_copy_label_method_native_files)
        CustomRomCopyKey.LABEL_METHOD_NATIVE_POLICY -> CopyEntry.Text(R.string.customrom_copy_label_method_native_policy)
        CustomRomCopyKey.LABEL_METHOD_NATIVE_SYMBOLS -> CopyEntry.Text(R.string.customrom_copy_label_method_native_symbols)
        CustomRomCopyKey.LABEL_METHOD_NATIVE_LIBRARY -> CopyEntry.Text(R.string.customrom_copy_label_method_native_library)
        CustomRomCopyKey.SECTION_BUILD_SIGNALS -> CopyEntry.Text(R.string.customrom_copy_section_build_signals)
        CustomRomCopyKey.SECTION_RUNTIME_SIGNALS -> CopyEntry.Text(R.string.customrom_copy_section_runtime_signals)
        CustomRomCopyKey.SECTION_FRAMEWORK_TRACES -> CopyEntry.Text(R.string.customrom_copy_section_framework_traces)
        CustomRomCopyKey.SECTION_IMPACT -> CopyEntry.Text(R.string.customrom_copy_section_impact)
        CustomRomCopyKey.SECTION_METHODS -> CopyEntry.Text(R.string.customrom_copy_section_methods)
        CustomRomCopyKey.SECTION_SCAN_SUMMARY -> CopyEntry.Text(R.string.customrom_copy_section_scan_summary)
        CustomRomCopyKey.PLURAL_VERDICT_MODIFICATIONS -> CopyEntry.Plural(R.plurals.customrom_copy_plural_verdict_modifications)
        CustomRomCopyKey.PLURAL_VERDICT_SYMBOL_TRACES -> CopyEntry.Plural(R.plurals.customrom_copy_plural_verdict_symbol_traces)
        CustomRomCopyKey.PLURAL_METHOD_HITS -> CopyEntry.Plural(R.plurals.customrom_copy_plural_method_hits)
        CustomRomCopyKey.PLURAL_METHOD_SIGNALS -> CopyEntry.Plural(R.plurals.customrom_copy_plural_method_signals)
        CustomRomCopyKey.PLURAL_METHOD_PACKAGES -> CopyEntry.Plural(R.plurals.customrom_copy_plural_method_packages)
        CustomRomCopyKey.PLURAL_METHOD_SERVICES -> CopyEntry.Plural(R.plurals.customrom_copy_plural_method_services)
        CustomRomCopyKey.PLURAL_METHOD_TRACES -> CopyEntry.Plural(R.plurals.customrom_copy_plural_method_traces)
    }
}
