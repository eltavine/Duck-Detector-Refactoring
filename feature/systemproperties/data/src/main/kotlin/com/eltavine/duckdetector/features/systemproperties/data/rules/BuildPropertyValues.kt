/*
 * Copyright 2026 Duck Apps Contributor
 * SPDX-License-Identifier: Apache-2.0
 */

package com.eltavine.duckdetector.features.systemproperties.data.rules

import java.util.regex.Pattern

internal fun BuildPropertyRule.expectedValue(read: (String) -> String?): String? {
    val explicit = read(property) ?: return null
    val value = if (fallbackProperty != null && (explicit.isEmpty() || explicit == "unknown")) {
        read(fallbackProperty) ?: return null
    } else explicit
    return when (format) {
        BuildPropertyFormat.STRING -> value.ifEmpty { defaultValue }
        BuildPropertyFormat.STRING_LIST -> stringList(value).joinToString(",")
        BuildPropertyFormat.STRING_SET -> stringList(value).distinct().sorted().joinToString(",")
        BuildPropertyFormat.INT -> propertyInt(value, defaultValue.toIntOrNull() ?: 0).toString()
        BuildPropertyFormat.JAVA_INT -> (value.toIntOrNull() ?: 0).toString()
        BuildPropertyFormat.BOOLEAN -> (value in setOf("1", "y", "yes", "on", "true")).toString()
        BuildPropertyFormat.INT_ONE -> (propertyInt(value, 0) == 1).toString()
        BuildPropertyFormat.STRING_ONE -> (value == "1").toString()
        BuildPropertyFormat.BUILD_ENG -> (value == "eng").toString()
        BuildPropertyFormat.BUILD_USERDEBUG -> (value == "userdebug").toString()
        BuildPropertyFormat.BUILD_USER -> (value == "user").toString()
        BuildPropertyFormat.TIME -> ((value.toLongOrNull() ?: -1L) * 1000L).toString()
        BuildPropertyFormat.FINGERPRINT -> value.ifEmpty { derivedFingerprint(read) ?: return null }
        BuildPropertyFormat.SDK_FULL -> fullSdk(value)?.toString()
        BuildPropertyFormat.FIRST_ABI -> stringList(value).firstOrNull()
        BuildPropertyFormat.SECOND_ABI -> stringList(value).getOrElse(1) { "" }
        BuildPropertyFormat.ACTIVE_CODENAMES -> activeCodenames(value).joinToString(",")
        BuildPropertyFormat.RESOURCES_SDK, BuildPropertyFormat.RESOURCES_SDK_FULL -> {
            val codenames = read("ro.build.version.all_codenames") ?: return null
            val count = activeCodenames(codenames).size
            if (format == BuildPropertyFormat.RESOURCES_SDK) {
                (propertyInt(value, 0) + count).toString()
            } else {
                ((fullSdk(value) ?: return null) + count * 100000).toString()
            }
        }
    }
}

private fun stringList(value: String): List<String> =
    if (value.isEmpty()) emptyList() else Pattern.compile(",").split(value).toList()

private fun activeCodenames(value: String): List<String> =
    stringList(value).let { if (it.firstOrNull() == "REL") emptyList() else it }

// SystemProperties.getInt uses libbase ParseInt, not Java Integer.parseInt
// Android 10 uses system/core/base/properties.cpp:47-51 and parseint.h:106-135
// AOSP android-17.0.0_r1, system/libbase/include/android-base/parseint.h:105-130
private fun propertyInt(value: String, defaultValue: Int): Int {
    val trimmed = value.trimStart(' ', '\t', '\n', '\r', '\u000B', '\u000C')
    return if (trimmed.startsWith("0x", ignoreCase = true)) {
        val digits = trimmed.substring(2)
        if (digits.isNotEmpty() && digits.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            digits.toLongOrNull(16)?.takeIf { it <= Int.MAX_VALUE }?.toInt() ?: defaultValue
        } else defaultValue
    } else {
        // strtoll accepts ASCII digits only and rejects trailing spaces
        if (trimmed.matches(Regex("[+-]?[0-9]+"))) trimmed.toIntOrNull() ?: defaultValue else defaultValue
    }
}

private fun fullSdk(value: String): Int? {
    val parts = value.split('.', limit = 2)
    val major = parts[0].toIntOrNull() ?: return null
    val minor = if (parts.size == 1) 0 else parts[1].toIntOrNull() ?: return null
    return if (major in 0 until 21474 && minor in 0 until 100000) major * 100000 + minor else null
}

private fun derivedFingerprint(read: (String) -> String?): String? {
    val parts = fingerprintProperties.map { (read(it) ?: return null).ifEmpty { "unknown" } }
    return "${parts[0]}/${parts[1]}/${parts[2]}:${parts[3]}/${parts[4]}/${parts[5]}:${parts[6]}/${parts[7]}"
}
