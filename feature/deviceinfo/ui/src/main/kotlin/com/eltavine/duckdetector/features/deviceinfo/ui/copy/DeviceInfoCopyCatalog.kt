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

package com.eltavine.duckdetector.features.deviceinfo.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.deviceinfo.presentation.copy.DeviceInfoCopyKey
import com.eltavine.duckdetector.features.deviceinfo.ui.R

/** Binds every Device Info copy key to one of the feature's own Android resources. */
val DeviceInfoCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.from(DeviceInfoCopyKey.entries) { key ->
    when (key) {
        DeviceInfoCopyKey.TITLE -> CopyEntry.Text(R.string.deviceinfo_copy_title)
        DeviceInfoCopyKey.SUBTITLE_LOADING -> CopyEntry.Text(R.string.deviceinfo_copy_subtitle_loading)
        DeviceInfoCopyKey.SUBTITLE_FAILED -> CopyEntry.Text(R.string.deviceinfo_copy_subtitle_failed)
        DeviceInfoCopyKey.SUBTITLE_READY -> CopyEntry.Plural(R.plurals.deviceinfo_copy_subtitle_ready)
        DeviceInfoCopyKey.VERDICT_LOADING -> CopyEntry.Text(R.string.deviceinfo_copy_verdict_loading)
        DeviceInfoCopyKey.VERDICT_FAILED -> CopyEntry.Text(R.string.deviceinfo_copy_verdict_failed)
        DeviceInfoCopyKey.VERDICT_READY -> CopyEntry.Text(R.string.deviceinfo_copy_verdict_ready)
        DeviceInfoCopyKey.SUMMARY_LOADING -> CopyEntry.Text(R.string.deviceinfo_copy_summary_loading)
        DeviceInfoCopyKey.SUMMARY_READY -> CopyEntry.Text(R.string.deviceinfo_copy_summary_ready)
        DeviceInfoCopyKey.ERROR_COLLECTION_FAILED ->
            CopyEntry.Text(R.string.deviceinfo_copy_error_collection_failed)
        DeviceInfoCopyKey.ERROR_UNKNOWN -> CopyEntry.Text(R.string.deviceinfo_copy_error_unknown)
        DeviceInfoCopyKey.PLACEHOLDER_PENDING ->
            CopyEntry.Text(R.string.deviceinfo_copy_placeholder_pending)
        DeviceInfoCopyKey.PLACEHOLDER_UNAVAILABLE ->
            CopyEntry.Text(R.string.deviceinfo_copy_placeholder_unavailable)
        DeviceInfoCopyKey.PLACEHOLDER_ERROR -> CopyEntry.Text(R.string.deviceinfo_copy_placeholder_error)
        DeviceInfoCopyKey.LOADING_LABEL -> CopyEntry.Text(R.string.deviceinfo_copy_loading_label)
        DeviceInfoCopyKey.ERROR_REASON_LABEL -> CopyEntry.Text(R.string.deviceinfo_copy_error_reason_label)
        DeviceInfoCopyKey.SECTION_IDENTITY -> CopyEntry.Text(R.string.deviceinfo_copy_section_identity)
        DeviceInfoCopyKey.SECTION_BUILD -> CopyEntry.Text(R.string.deviceinfo_copy_section_build)
        DeviceInfoCopyKey.SECTION_ANDROID -> CopyEntry.Text(R.string.deviceinfo_copy_section_android)
        DeviceInfoCopyKey.SECTION_RUNTIME -> CopyEntry.Text(R.string.deviceinfo_copy_section_runtime)
        DeviceInfoCopyKey.SECTION_CONTEXT -> CopyEntry.Text(R.string.deviceinfo_copy_section_context)
        DeviceInfoCopyKey.LABEL_ANDROID -> CopyEntry.Text(R.string.deviceinfo_copy_label_android)
        DeviceInfoCopyKey.LABEL_BRAND -> CopyEntry.Text(R.string.deviceinfo_copy_label_brand)
        DeviceInfoCopyKey.LABEL_MODEL -> CopyEntry.Text(R.string.deviceinfo_copy_label_model)
        DeviceInfoCopyKey.LABEL_SDK -> CopyEntry.Text(R.string.deviceinfo_copy_label_sdk)
        DeviceInfoCopyKey.LABEL_MANUFACTURER -> CopyEntry.Text(R.string.deviceinfo_copy_label_manufacturer)
        DeviceInfoCopyKey.LABEL_DEVICE -> CopyEntry.Text(R.string.deviceinfo_copy_label_device)
        DeviceInfoCopyKey.LABEL_PRODUCT -> CopyEntry.Text(R.string.deviceinfo_copy_label_product)
        DeviceInfoCopyKey.LABEL_BOARD -> CopyEntry.Text(R.string.deviceinfo_copy_label_board)
        DeviceInfoCopyKey.LABEL_HARDWARE -> CopyEntry.Text(R.string.deviceinfo_copy_label_hardware)
        DeviceInfoCopyKey.LABEL_BOOTLOADER -> CopyEntry.Text(R.string.deviceinfo_copy_label_bootloader)
        DeviceInfoCopyKey.LABEL_FINGERPRINT -> CopyEntry.Text(R.string.deviceinfo_copy_label_fingerprint)
        DeviceInfoCopyKey.LABEL_BUILD_ID -> CopyEntry.Text(R.string.deviceinfo_copy_label_build_id)
        DeviceInfoCopyKey.LABEL_INCREMENTAL -> CopyEntry.Text(R.string.deviceinfo_copy_label_incremental)
        DeviceInfoCopyKey.LABEL_BUILD_TYPE -> CopyEntry.Text(R.string.deviceinfo_copy_label_build_type)
        DeviceInfoCopyKey.LABEL_TAGS -> CopyEntry.Text(R.string.deviceinfo_copy_label_tags)
        DeviceInfoCopyKey.LABEL_BUILD_USER -> CopyEntry.Text(R.string.deviceinfo_copy_label_build_user)
        DeviceInfoCopyKey.LABEL_BUILD_HOST -> CopyEntry.Text(R.string.deviceinfo_copy_label_build_host)
        DeviceInfoCopyKey.LABEL_RELEASE -> CopyEntry.Text(R.string.deviceinfo_copy_label_release)
        DeviceInfoCopyKey.LABEL_CODENAME -> CopyEntry.Text(R.string.deviceinfo_copy_label_codename)
        DeviceInfoCopyKey.LABEL_SECURITY_PATCH ->
            CopyEntry.Text(R.string.deviceinfo_copy_label_security_patch)
        DeviceInfoCopyKey.LABEL_PREVIEW_SDK -> CopyEntry.Text(R.string.deviceinfo_copy_label_preview_sdk)
        DeviceInfoCopyKey.LABEL_PRIMARY_ABI -> CopyEntry.Text(R.string.deviceinfo_copy_label_primary_abi)
        DeviceInfoCopyKey.LABEL_ABI_LIST -> CopyEntry.Text(R.string.deviceinfo_copy_label_abi_list)
        DeviceInfoCopyKey.LABEL_32_BIT_ABIS -> CopyEntry.Text(R.string.deviceinfo_copy_label_32_bit_abis)
        DeviceInfoCopyKey.LABEL_64_BIT_ABIS -> CopyEntry.Text(R.string.deviceinfo_copy_label_64_bit_abis)
        DeviceInfoCopyKey.LABEL_KERNEL -> CopyEntry.Text(R.string.deviceinfo_copy_label_kernel)
        DeviceInfoCopyKey.LABEL_LOCALE -> CopyEntry.Text(R.string.deviceinfo_copy_label_locale)
        DeviceInfoCopyKey.LABEL_TIME_ZONE -> CopyEntry.Text(R.string.deviceinfo_copy_label_time_zone)
        DeviceInfoCopyKey.LABEL_RESOLUTION -> CopyEntry.Text(R.string.deviceinfo_copy_label_resolution)
        DeviceInfoCopyKey.LABEL_DENSITY -> CopyEntry.Text(R.string.deviceinfo_copy_label_density)
        DeviceInfoCopyKey.LABEL_REFRESH_RATE -> CopyEntry.Text(R.string.deviceinfo_copy_label_refresh_rate)
    }
}
