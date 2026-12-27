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

package com.eltavine.duckdetector.features.playintegrityfix.data.rules

import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixPropertyCategory
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalLabel

data class PlayIntegrityFixPropertyRule(
    val property: String,
    val label: String,
    val category: PlayIntegrityFixPropertyCategory,
    val labelKind: PlayIntegrityFixSignalLabel? = null,
)

object PlayIntegrityFixCatalog {

    val rules: List<PlayIntegrityFixPropertyRule> = listOf(
        PlayIntegrityFixPropertyRule(
            "persist.sys.spoof.gms",
            "GMS spoof",
            PlayIntegrityFixPropertyCategory.CONTROL,
            PlayIntegrityFixSignalLabel.GMS_SPOOF,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pihooks.disable.gms",
            "GMS hook toggle",
            PlayIntegrityFixPropertyCategory.CONTROL,
            PlayIntegrityFixSignalLabel.GMS_HOOK_TOGGLE,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pihooks_ID",
            "Hook profile ID",
            PlayIntegrityFixPropertyCategory.CONTROL,
            PlayIntegrityFixSignalLabel.HOOK_PROFILE_ID,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pihooks_DEVICE_INIT",
            "Device init hook",
            PlayIntegrityFixPropertyCategory.CONTROL,
            PlayIntegrityFixSignalLabel.DEVICE_INIT_HOOK,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pixelprops.pi",
            "Play Integrity pixel props",
            PlayIntegrityFixPropertyCategory.PIXEL,
            PlayIntegrityFixSignalLabel.PI_PIXEL_PROPS,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pixelprops.gms",
            "GMS pixel props",
            PlayIntegrityFixPropertyCategory.PIXEL,
            PlayIntegrityFixSignalLabel.GMS_PIXEL_PROPS,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pixelprops.gapps",
            "GApps pixel props",
            PlayIntegrityFixPropertyCategory.PIXEL,
            PlayIntegrityFixSignalLabel.GAPPS_PIXEL_PROPS,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pixelprops.google",
            "Google pixel props",
            PlayIntegrityFixPropertyCategory.PIXEL,
            PlayIntegrityFixSignalLabel.GOOGLE_PIXEL_PROPS,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pihooks_BRAND",
            "Spoofed brand",
            PlayIntegrityFixPropertyCategory.DEVICE,
            PlayIntegrityFixSignalLabel.SPOOFED_BRAND,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pihooks_MODEL",
            "Spoofed model",
            PlayIntegrityFixPropertyCategory.DEVICE,
            PlayIntegrityFixSignalLabel.SPOOFED_MODEL,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pihooks_DEVICE",
            "Spoofed device",
            PlayIntegrityFixPropertyCategory.DEVICE,
            PlayIntegrityFixSignalLabel.SPOOFED_DEVICE,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pihooks_PRODUCT",
            "Spoofed product",
            PlayIntegrityFixPropertyCategory.DEVICE,
            PlayIntegrityFixSignalLabel.SPOOFED_PRODUCT,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pihooks_MANUFACTURE",
            "Spoofed manufacture",
            PlayIntegrityFixPropertyCategory.DEVICE,
            PlayIntegrityFixSignalLabel.SPOOFED_MANUFACTURE,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pihooks_MANUFACTURER",
            "Spoofed manufacturer",
            PlayIntegrityFixPropertyCategory.DEVICE,
            PlayIntegrityFixSignalLabel.SPOOFED_MANUFACTURER,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pihooks_RELEASE",
            "Spoofed Android release",
            PlayIntegrityFixPropertyCategory.SECURITY,
            PlayIntegrityFixSignalLabel.SPOOFED_ANDROID_RELEASE,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pihooks_SDK_INT",
            "Spoofed SDK level",
            PlayIntegrityFixPropertyCategory.SECURITY,
            PlayIntegrityFixSignalLabel.SPOOFED_SDK_LEVEL,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pihooks_FINGERPRINT",
            "Spoofed fingerprint",
            PlayIntegrityFixPropertyCategory.SECURITY,
            PlayIntegrityFixSignalLabel.SPOOFED_FINGERPRINT,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pihooks_SECURITY_PA",
            "Spoofed security patch",
            PlayIntegrityFixPropertyCategory.SECURITY,
            PlayIntegrityFixSignalLabel.SPOOFED_SECURITY_PATCH,
        ),
        PlayIntegrityFixPropertyRule(
            "persist.sys.pihooks_SECURITY_PATCH",
            "Spoofed security patch",
            PlayIntegrityFixPropertyCategory.SECURITY,
            PlayIntegrityFixSignalLabel.SPOOFED_SECURITY_PATCH,
        ),
    )
}
