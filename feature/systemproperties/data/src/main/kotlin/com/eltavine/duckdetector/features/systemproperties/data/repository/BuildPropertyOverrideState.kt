/*
 * Copyright 2026 Duck Apps Contributor
 * SPDX-License-Identifier: Apache-2.0
 */

package com.eltavine.duckdetector.features.systemproperties.data.repository

import android.system.Os
import java.io.File

internal fun readBuildPropertyOverrideState(): Result<Boolean> = runCatching {
    // Use libc's live environment because zygote can set this after Java initialization
    // AOSP android-17.0.0_r1, bionic system_properties.cpp:145-152
    if (Os.getenv("BIONIC_APPCOMPAT_OVERRIDE") != null) {
        true
    } else {
        File("/proc/self/mountinfo").useLines { hasPropertyOverrideMount(it) }
    }
}

internal fun hasPropertyOverrideMount(lines: Sequence<String>): Boolean {
    var sawMount = false
    for (line in lines) {
        if (line.isBlank()) continue
        val fields = line.split(' ')
        require(fields.size >= 10 && fields.indexOf("-") >= 6) { "Invalid mountinfo record" }
        sawMount = true
        // Android 15/16 bind the appcompat subtree over the ordinary property directory
        // AOSP android-16.0.0_r1, com_android_internal_os_Zygote.cpp:1820-1833
        if (fields[4] == "/dev/__properties__" &&
            fields[3].endsWith("/__properties__/appcompat_override")) return true
    }
    check(sawMount) { "No mountinfo records" }
    return false
}
