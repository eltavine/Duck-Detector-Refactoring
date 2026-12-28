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

package com.eltavine.duckdetector.features.bootloader.data.repository

import com.eltavine.duckdetector.capability.systemproperties.domain.MultiSourcePropertyRead
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import com.eltavine.duckdetector.features.bootloader.data.rules.BootloaderCatalog
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyId
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyText
import com.eltavine.duckdetector.features.bootloader.domain.bootloaderCopy
import com.eltavine.duckdetector.features.bootloader.domain.joinBootloaderCopyLines
import com.eltavine.duckdetector.features.bootloader.domain.rawCopyArg
import com.eltavine.duckdetector.features.bootloader.domain.textCopyArg

internal fun propertyBadgeValueCopy(property: String, value: String): BootloaderCopyText? =
    when (property) {
        BootloaderCatalog.PARTITION_SYSTEM_VERIFIED,
        BootloaderCatalog.PARTITION_VENDOR_VERIFIED,
        BootloaderCatalog.PARTITION_PRODUCT_VERIFIED,
        BootloaderCatalog.PARTITION_SYSTEM_EXT_VERIFIED,
        BootloaderCatalog.PARTITION_ODM_VERIFIED -> when (value) {
            "1" -> bootloaderCopy(BootloaderCopyId.VALUE_PARTITION_ENFORCING)
            "2" -> bootloaderCopy(BootloaderCopyId.VALUE_PARTITION_LOGGING)
            "0" -> bootloaderCopy(BootloaderCopyId.VALUE_PARTITION_DISABLED)
            else -> null
        }

        BootloaderCatalog.WARRANTY_BIT,
        BootloaderCatalog.WARRANTY_BIT_ALT -> when (value) {
            "0" -> bootloaderCopy(BootloaderCopyId.VALUE_WARRANTY_INTACT)
            "1" -> bootloaderCopy(BootloaderCopyId.VALUE_WARRANTY_TRIPPED)
            else -> null
        }

        BootloaderCatalog.VBMETA_DIGEST -> if (emptyInputDigestAlgorithm(value) != null) {
            bootloaderCopy(BootloaderCopyId.VALUE_EMPTY_INPUT_DIGEST)
        } else {
            null
        }

        else -> null
    }

internal fun sourceLabelCopy(source: SystemPropertySource): BootloaderCopyText {
    val id = when (source) {
        SystemPropertySource.REFLECTION -> BootloaderCopyId.SOURCE_REFLECTION
        SystemPropertySource.GETPROP -> BootloaderCopyId.SOURCE_GETPROP
        SystemPropertySource.JVM -> BootloaderCopyId.SOURCE_JVM
        SystemPropertySource.BUILD -> BootloaderCopyId.SOURCE_BUILD
        SystemPropertySource.NATIVE_LIBC -> BootloaderCopyId.SOURCE_NATIVE_LIBC
        SystemPropertySource.CMDLINE -> BootloaderCopyId.SOURCE_CMDLINE
        SystemPropertySource.BOOTCONFIG -> BootloaderCopyId.SOURCE_BOOTCONFIG
    }
    return bootloaderCopy(id)
}

internal fun buildPropertyDetailCopy(
    property: String,
    read: MultiSourcePropertyRead,
    isSamsungDevice: Boolean,
): BootloaderCopyText {
    val parts = mutableListOf<BootloaderCopyText?>()
    parts += bootloaderCopy(
        BootloaderCopyId.DETAIL_PROPERTY_SOURCE,
        textCopyArg(sourceLabelCopy(read.preferredSource)),
    )
    when (property) {
        BootloaderCatalog.WARRANTY_BIT,
        BootloaderCatalog.WARRANTY_BIT_ALT -> {
            parts += if (isSamsungDevice) {
                bootloaderCopy(BootloaderCopyId.DETAIL_PROPERTY_WARRANTY_SAMSUNG)
            } else {
                bootloaderCopy(BootloaderCopyId.DETAIL_PROPERTY_WARRANTY_GENERIC)
            }
        }

        BootloaderCatalog.KNOX_STATE -> {
            parts += bootloaderCopy(BootloaderCopyId.DETAIL_PROPERTY_KNOX)
        }

        BootloaderCatalog.VBMETA_DIGEST -> {
            parts += bootloaderCopy(BootloaderCopyId.DETAIL_PROPERTY_VBMETA_DIGEST)
            emptyInputDigestAlgorithm(read.preferredValue)?.let { algorithm ->
                parts += bootloaderCopy(
                    BootloaderCopyId.DETAIL_PROPERTY_VBMETA_EMPTY_DIGEST,
                    rawCopyArg(algorithm),
                )
            }
        }

        BootloaderCatalog.VERITYMODE -> {
            parts += bootloaderCopy(BootloaderCopyId.DETAIL_PROPERTY_VERITYMODE)
        }

        BootloaderCatalog.PARTITION_SYSTEM_VERIFIED,
        BootloaderCatalog.PARTITION_VENDOR_VERIFIED,
        BootloaderCatalog.PARTITION_PRODUCT_VERIFIED,
        BootloaderCatalog.PARTITION_SYSTEM_EXT_VERIFIED,
        BootloaderCatalog.PARTITION_ODM_VERIFIED -> {
            parts += bootloaderCopy(BootloaderCopyId.DETAIL_PROPERTY_PARTITION)
        }
    }
    val observedSources = read.sourceValues.count { it.value.isNotBlank() }
    if (observedSources > 1) {
        parts += bootloaderCopy(
            BootloaderCopyId.DETAIL_PROPERTY_CROSS_CHECKED,
            rawCopyArg(observedSources.toString()),
        )
    }
    parts += bootloaderCopy(
        BootloaderCopyId.DETAIL_PROPERTY_OBSERVED,
        rawCopyArg(read.preferredValue),
    )
    return joinBootloaderCopyLines(parts)!!
}
