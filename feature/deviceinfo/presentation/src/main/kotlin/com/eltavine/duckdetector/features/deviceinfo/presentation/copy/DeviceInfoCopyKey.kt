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

package com.eltavine.duckdetector.features.deviceinfo.presentation.copy

import com.eltavine.duckdetector.core.copy.CopyKey

/** Every user-visible fixed string owned by the Device Info card. */
enum class DeviceInfoCopyKey : CopyKey {
    TITLE,
    SUBTITLE_LOADING,
    SUBTITLE_FAILED,
    SUBTITLE_READY,
    VERDICT_LOADING,
    VERDICT_FAILED,
    VERDICT_READY,
    SUMMARY_LOADING,
    SUMMARY_READY,
    ERROR_COLLECTION_FAILED,
    ERROR_UNKNOWN,
    PLACEHOLDER_PENDING,
    PLACEHOLDER_UNAVAILABLE,
    PLACEHOLDER_ERROR,
    LOADING_LABEL,
    ERROR_REASON_LABEL,
    SECTION_IDENTITY,
    SECTION_BUILD,
    SECTION_ANDROID,
    SECTION_RUNTIME,
    SECTION_CONTEXT,
    LABEL_ANDROID,
    LABEL_BRAND,
    LABEL_MODEL,
    LABEL_SDK,
    LABEL_MANUFACTURER,
    LABEL_DEVICE,
    LABEL_PRODUCT,
    LABEL_BOARD,
    LABEL_HARDWARE,
    LABEL_BOOTLOADER,
    LABEL_FINGERPRINT,
    LABEL_BUILD_ID,
    LABEL_INCREMENTAL,
    LABEL_BUILD_TYPE,
    LABEL_TAGS,
    LABEL_BUILD_USER,
    LABEL_BUILD_HOST,
    LABEL_RELEASE,
    LABEL_CODENAME,
    LABEL_SECURITY_PATCH,
    LABEL_PREVIEW_SDK,
    LABEL_PRIMARY_ABI,
    LABEL_ABI_LIST,
    LABEL_32_BIT_ABIS,
    LABEL_64_BIT_ABIS,
    LABEL_KERNEL,
    LABEL_LOCALE,
    LABEL_TIME_ZONE,
    LABEL_RESOLUTION,
    LABEL_DENSITY,
    LABEL_REFRESH_RATE,
}
