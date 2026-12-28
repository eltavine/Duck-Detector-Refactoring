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

package com.eltavine.duckdetector.features.playintegrityfix.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.playintegrityfix.presentation.copy.PlayIntegrityFixCopyKey
import com.eltavine.duckdetector.features.playintegrityfix.ui.R

/** Binds every Play Integrity Fix copy key to one of the feature's own Android resources. */
val PlayIntegrityFixCopyCatalog: AndroidCopyCatalog =
    AndroidCopyCatalog.from(PlayIntegrityFixCopyKey.entries) { key ->
        when (key) {
            PlayIntegrityFixCopyKey.TITLE -> text(R.string.playintegrityfix_copy_title)
            PlayIntegrityFixCopyKey.SUBTITLE_LOADING -> text(R.string.playintegrityfix_copy_subtitle_loading)
            PlayIntegrityFixCopyKey.SUBTITLE_FAILED -> text(R.string.playintegrityfix_copy_subtitle_failed)
            PlayIntegrityFixCopyKey.SUBTITLE_READY -> text(R.string.playintegrityfix_copy_subtitle_ready)
            PlayIntegrityFixCopyKey.VERDICT_LOADING -> text(R.string.playintegrityfix_copy_verdict_loading)
            PlayIntegrityFixCopyKey.VERDICT_FAILED -> text(R.string.playintegrityfix_copy_verdict_failed)
            PlayIntegrityFixCopyKey.VERDICT_DANGER -> plural(R.plurals.playintegrityfix_copy_verdict_danger)
            PlayIntegrityFixCopyKey.VERDICT_REVIEW -> plural(R.plurals.playintegrityfix_copy_verdict_review)
            PlayIntegrityFixCopyKey.VERDICT_NATIVE_REDUCED -> text(R.string.playintegrityfix_copy_verdict_native_reduced)
            PlayIntegrityFixCopyKey.VERDICT_CLEAN -> text(R.string.playintegrityfix_copy_verdict_clean)
            PlayIntegrityFixCopyKey.SUMMARY_LOADING -> text(R.string.playintegrityfix_copy_summary_loading)
            PlayIntegrityFixCopyKey.SUMMARY_FAILED -> text(R.string.playintegrityfix_copy_summary_failed)
            PlayIntegrityFixCopyKey.SUMMARY_DANGER -> text(R.string.playintegrityfix_copy_summary_danger)
            PlayIntegrityFixCopyKey.SUMMARY_WARNING -> text(R.string.playintegrityfix_copy_summary_warning)
            PlayIntegrityFixCopyKey.SUMMARY_CLEAN -> text(R.string.playintegrityfix_copy_summary_clean)
            PlayIntegrityFixCopyKey.SUMMARY_NATIVE_UNAVAILABLE ->
                text(R.string.playintegrityfix_copy_summary_native_unavailable)

            PlayIntegrityFixCopyKey.FACT_DIRECT -> text(R.string.playintegrityfix_copy_fact_direct)
            PlayIntegrityFixCopyKey.FACT_REVIEW -> text(R.string.playintegrityfix_copy_fact_review)
            PlayIntegrityFixCopyKey.FACT_PROPS -> text(R.string.playintegrityfix_copy_fact_props)
            PlayIntegrityFixCopyKey.FACT_NATIVE -> text(R.string.playintegrityfix_copy_fact_native)
            PlayIntegrityFixCopyKey.VALUE_PENDING -> text(R.string.playintegrityfix_copy_value_pending)
            PlayIntegrityFixCopyKey.VALUE_ERROR -> text(R.string.playintegrityfix_copy_value_error)
            PlayIntegrityFixCopyKey.VALUE_NA -> text(R.string.playintegrityfix_copy_value_na)
            PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE -> text(R.string.playintegrityfix_copy_value_unavailable)
            PlayIntegrityFixCopyKey.VALUE_NONE -> text(R.string.playintegrityfix_copy_value_none)
            PlayIntegrityFixCopyKey.VALUE_CLEAN -> text(R.string.playintegrityfix_copy_value_clean)
            PlayIntegrityFixCopyKey.VALUE_FAILED -> text(R.string.playintegrityfix_copy_value_failed)
            PlayIntegrityFixCopyKey.VALUE_LOADED -> text(R.string.playintegrityfix_copy_value_loaded)
            PlayIntegrityFixCopyKey.VALUE_MISMATCH -> text(R.string.playintegrityfix_copy_value_mismatch)
            PlayIntegrityFixCopyKey.VALUE_SET -> text(R.string.playintegrityfix_copy_value_set)
            PlayIntegrityFixCopyKey.VALUE_DANGER -> text(R.string.playintegrityfix_copy_value_danger)
            PlayIntegrityFixCopyKey.VALUE_REVIEW -> text(R.string.playintegrityfix_copy_value_review)
            PlayIntegrityFixCopyKey.VALUE_ALIGNED -> text(R.string.playintegrityfix_copy_value_aligned)
            PlayIntegrityFixCopyKey.VALUE_PARTIAL -> text(R.string.playintegrityfix_copy_value_partial)
            PlayIntegrityFixCopyKey.VALUE_NOT_NEEDED -> text(R.string.playintegrityfix_copy_value_not_needed)

            PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_CONTROL ->
                text(R.string.playintegrityfix_copy_property_category_control)

            PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_PIXEL -> text(R.string.playintegrityfix_copy_property_category_pixel)
            PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_DEVICE ->
                text(R.string.playintegrityfix_copy_property_category_device)

            PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_SECURITY ->
                text(R.string.playintegrityfix_copy_property_category_security)

            PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_RUNTIME ->
                text(R.string.playintegrityfix_copy_property_category_runtime)

            PlayIntegrityFixCopyKey.SOURCE_REFLECTION -> text(R.string.playintegrityfix_copy_source_reflection)
            PlayIntegrityFixCopyKey.SOURCE_GETPROP -> text(R.string.playintegrityfix_copy_source_getprop)
            PlayIntegrityFixCopyKey.SOURCE_JVM -> text(R.string.playintegrityfix_copy_source_jvm)
            PlayIntegrityFixCopyKey.SOURCE_NATIVE_LIBC -> text(R.string.playintegrityfix_copy_source_native_libc)
            PlayIntegrityFixCopyKey.SOURCE_NATIVE_MAPS -> text(R.string.playintegrityfix_copy_source_native_maps)
            PlayIntegrityFixCopyKey.LABEL_GMS_SPOOF -> text(R.string.playintegrityfix_copy_label_gms_spoof)
            PlayIntegrityFixCopyKey.LABEL_GMS_HOOK_TOGGLE -> text(R.string.playintegrityfix_copy_label_gms_hook_toggle)
            PlayIntegrityFixCopyKey.LABEL_HOOK_PROFILE_ID -> text(R.string.playintegrityfix_copy_label_hook_profile_id)
            PlayIntegrityFixCopyKey.LABEL_DEVICE_INIT_HOOK -> text(R.string.playintegrityfix_copy_label_device_init_hook)
            PlayIntegrityFixCopyKey.LABEL_PI_PIXEL_PROPS -> text(R.string.playintegrityfix_copy_label_pi_pixel_props)
            PlayIntegrityFixCopyKey.LABEL_GMS_PIXEL_PROPS -> text(R.string.playintegrityfix_copy_label_gms_pixel_props)
            PlayIntegrityFixCopyKey.LABEL_GAPPS_PIXEL_PROPS -> text(R.string.playintegrityfix_copy_label_gapps_pixel_props)
            PlayIntegrityFixCopyKey.LABEL_GOOGLE_PIXEL_PROPS -> text(R.string.playintegrityfix_copy_label_google_pixel_props)
            PlayIntegrityFixCopyKey.LABEL_SPOOFED_BRAND -> text(R.string.playintegrityfix_copy_label_spoofed_brand)
            PlayIntegrityFixCopyKey.LABEL_SPOOFED_MODEL -> text(R.string.playintegrityfix_copy_label_spoofed_model)
            PlayIntegrityFixCopyKey.LABEL_SPOOFED_DEVICE -> text(R.string.playintegrityfix_copy_label_spoofed_device)
            PlayIntegrityFixCopyKey.LABEL_SPOOFED_PRODUCT -> text(R.string.playintegrityfix_copy_label_spoofed_product)
            PlayIntegrityFixCopyKey.LABEL_SPOOFED_MANUFACTURE ->
                text(R.string.playintegrityfix_copy_label_spoofed_manufacture)

            PlayIntegrityFixCopyKey.LABEL_SPOOFED_MANUFACTURER ->
                text(R.string.playintegrityfix_copy_label_spoofed_manufacturer)

            PlayIntegrityFixCopyKey.LABEL_SPOOFED_ANDROID_RELEASE ->
                text(R.string.playintegrityfix_copy_label_spoofed_android_release)

            PlayIntegrityFixCopyKey.LABEL_SPOOFED_SDK_LEVEL -> text(R.string.playintegrityfix_copy_label_spoofed_sdk_level)
            PlayIntegrityFixCopyKey.LABEL_SPOOFED_FINGERPRINT ->
                text(R.string.playintegrityfix_copy_label_spoofed_fingerprint)

            PlayIntegrityFixCopyKey.LABEL_SPOOFED_SECURITY_PATCH ->
                text(R.string.playintegrityfix_copy_label_spoofed_security_patch)

            PlayIntegrityFixCopyKey.LABEL_SOURCE_MISMATCH -> text(R.string.playintegrityfix_copy_label_source_mismatch)
            PlayIntegrityFixCopyKey.LABEL_TRACE_KEYSTORE_ASSOCIATED_PIF ->
                text(R.string.playintegrityfix_copy_label_trace_keystore_associated_pif)

            PlayIntegrityFixCopyKey.LABEL_TRACE_PIXEL_PROPS_RUNTIME ->
                text(R.string.playintegrityfix_copy_label_trace_pixel_props_runtime)

            PlayIntegrityFixCopyKey.LABEL_TRACE_PIF_RUNTIME ->
                text(R.string.playintegrityfix_copy_label_trace_pif_runtime)

            PlayIntegrityFixCopyKey.ROW_CONSISTENCY_ALIGNMENT -> text(R.string.playintegrityfix_copy_row_consistency_alignment)
            PlayIntegrityFixCopyKey.ROW_NATIVE_MAPS_TRACE -> text(R.string.playintegrityfix_copy_row_native_maps_trace)
            PlayIntegrityFixCopyKey.ROW_NATIVE_LIBC_RESIDUE -> text(R.string.playintegrityfix_copy_row_native_libc_residue)
            PlayIntegrityFixCopyKey.DETAIL_SOURCE -> text(R.string.playintegrityfix_copy_detail_source)
            PlayIntegrityFixCopyKey.DETAIL_CATEGORY -> text(R.string.playintegrityfix_copy_detail_category)
            PlayIntegrityFixCopyKey.DETAIL_PREFERRED_SOURCE -> text(R.string.playintegrityfix_copy_detail_preferred_source)
            PlayIntegrityFixCopyKey.DETAIL_VALUE -> text(R.string.playintegrityfix_copy_detail_value)
            PlayIntegrityFixCopyKey.DETAIL_NON_EMPTY_SOURCES -> text(R.string.playintegrityfix_copy_detail_non_empty_sources)
            PlayIntegrityFixCopyKey.DETAIL_SOURCE_VALUE -> text(R.string.playintegrityfix_copy_detail_source_value)

            PlayIntegrityFixCopyKey.METHOD_REFLECTION_API -> text(R.string.playintegrityfix_copy_method_reflection_api)
            PlayIntegrityFixCopyKey.METHOD_GETPROP_SNAPSHOT -> text(R.string.playintegrityfix_copy_method_getprop_snapshot)
            PlayIntegrityFixCopyKey.METHOD_JVM_FALLBACK -> text(R.string.playintegrityfix_copy_method_jvm_fallback)
            PlayIntegrityFixCopyKey.METHOD_NATIVE_LIBC_PROPS -> text(R.string.playintegrityfix_copy_method_native_libc_props)
            PlayIntegrityFixCopyKey.METHOD_NATIVE_MAPS -> text(R.string.playintegrityfix_copy_method_native_maps)
            PlayIntegrityFixCopyKey.METHOD_PROPERTY_CATALOG -> text(R.string.playintegrityfix_copy_method_property_catalog)
            PlayIntegrityFixCopyKey.METHOD_SOURCE_CONSISTENCY -> text(R.string.playintegrityfix_copy_method_source_consistency)
            PlayIntegrityFixCopyKey.DETAIL_METHOD_REFLECTION_API ->
                text(R.string.playintegrityfix_copy_detail_method_reflection_api)

            PlayIntegrityFixCopyKey.DETAIL_METHOD_GETPROP_SNAPSHOT ->
                text(R.string.playintegrityfix_copy_detail_method_getprop_snapshot)

            PlayIntegrityFixCopyKey.DETAIL_METHOD_JVM_FALLBACK ->
                text(R.string.playintegrityfix_copy_detail_method_jvm_fallback)

            PlayIntegrityFixCopyKey.DETAIL_METHOD_NATIVE_LIBC_PROPS ->
                text(R.string.playintegrityfix_copy_detail_method_native_libc_props)

            PlayIntegrityFixCopyKey.DETAIL_METHOD_NATIVE_MAPS -> text(R.string.playintegrityfix_copy_detail_method_native_maps)
            PlayIntegrityFixCopyKey.DETAIL_METHOD_PROPERTY_CATALOG ->
                text(R.string.playintegrityfix_copy_detail_method_property_catalog)

            PlayIntegrityFixCopyKey.DETAIL_METHOD_SOURCE_CONSISTENCY ->
                text(R.string.playintegrityfix_copy_detail_method_source_consistency)

            PlayIntegrityFixCopyKey.METHOD_SUMMARY_HITS -> plural(R.plurals.playintegrityfix_copy_method_summary_hits)
            PlayIntegrityFixCopyKey.METHOD_SUMMARY_FALLBACKS ->
                plural(R.plurals.playintegrityfix_copy_method_summary_fallbacks)

            PlayIntegrityFixCopyKey.METHOD_SUMMARY_TRACES -> plural(R.plurals.playintegrityfix_copy_method_summary_traces)
            PlayIntegrityFixCopyKey.METHOD_SUMMARY_MISMATCHES ->
                plural(R.plurals.playintegrityfix_copy_method_summary_mismatches)

            PlayIntegrityFixCopyKey.IMPACT_LOADING -> text(R.string.playintegrityfix_copy_impact_loading)
            PlayIntegrityFixCopyKey.IMPACT_FAILED -> text(R.string.playintegrityfix_copy_impact_failed)
            PlayIntegrityFixCopyKey.IMPACT_PROPERTIES -> text(R.string.playintegrityfix_copy_impact_properties)
            PlayIntegrityFixCopyKey.IMPACT_CONSISTENCY -> text(R.string.playintegrityfix_copy_impact_consistency)
            PlayIntegrityFixCopyKey.IMPACT_NATIVE -> text(R.string.playintegrityfix_copy_impact_native)
            PlayIntegrityFixCopyKey.IMPACT_CLEAN -> text(R.string.playintegrityfix_copy_impact_clean)
            PlayIntegrityFixCopyKey.IMPACT_NATIVE_UNAVAILABLE -> text(R.string.playintegrityfix_copy_impact_native_unavailable)
            PlayIntegrityFixCopyKey.IMPACT_CAUTION -> text(R.string.playintegrityfix_copy_impact_caution)

            PlayIntegrityFixCopyKey.ROW_PROPERTIES_CHECKED -> text(R.string.playintegrityfix_copy_row_properties_checked)
            PlayIntegrityFixCopyKey.ROW_PROPERTY_HITS -> text(R.string.playintegrityfix_copy_row_property_hits)
            PlayIntegrityFixCopyKey.ROW_REFLECTION_HITS -> text(R.string.playintegrityfix_copy_row_reflection_hits)
            PlayIntegrityFixCopyKey.ROW_GETPROP_HITS -> text(R.string.playintegrityfix_copy_row_getprop_hits)
            PlayIntegrityFixCopyKey.ROW_JVM_HITS -> text(R.string.playintegrityfix_copy_row_jvm_hits)
            PlayIntegrityFixCopyKey.ROW_NATIVE_PROP_HITS -> text(R.string.playintegrityfix_copy_row_native_prop_hits)
            PlayIntegrityFixCopyKey.ROW_NATIVE_TRACES -> text(R.string.playintegrityfix_copy_row_native_traces)
            PlayIntegrityFixCopyKey.ROW_NATIVE_LIBRARY -> text(R.string.playintegrityfix_copy_row_native_library)

            PlayIntegrityFixCopyKey.SECTION_SPOOF_PROPERTIES ->
                text(R.string.playintegrityfix_section_spoof_properties)

            PlayIntegrityFixCopyKey.SECTION_CROSS_SOURCE_CONSISTENCY ->
                text(R.string.playintegrityfix_section_cross_source_consistency)

            PlayIntegrityFixCopyKey.SECTION_RUNTIME_TRACES -> text(R.string.playintegrityfix_section_runtime_traces)
            PlayIntegrityFixCopyKey.SECTION_IMPACT -> text(R.string.playintegrityfix_section_impact)
            PlayIntegrityFixCopyKey.SECTION_DETECTION_METHODS -> text(R.string.playintegrityfix_section_detection_methods)
            PlayIntegrityFixCopyKey.SECTION_SCAN_SUMMARY -> text(R.string.playintegrityfix_section_scan_summary)
        }
    }

private fun text(resourceId: Int): CopyEntry = CopyEntry.Text(resourceId)

private fun plural(resourceId: Int): CopyEntry = CopyEntry.Plural(resourceId)
