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

package com.eltavine.duckdetector.features.lsposed.data.probes.pm

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class PackageManagerProbeHostPolicyTest {

    @Test
    fun `api below 29 is unsupported`() {
        assertEquals(
            "Requires Android 10 or newer.",
            PackageManagerProbeHostPolicy.unsupportedReason(
                apiLevel = 28,
                hasInstallPrivilege = false,
                isDeviceOwner = false,
                isProfileOwner = false,
            ),
        )
    }

    @Test
    fun `api 29 and 30 allow ordinary hosts`() {
        listOf(29, 30).forEach { apiLevel ->
            assertNull(
                PackageManagerProbeHostPolicy.unsupportedReason(
                    apiLevel = apiLevel,
                    hasInstallPrivilege = false,
                    isDeviceOwner = false,
                    isProfileOwner = false,
                ),
            )
        }
    }

    @Test
    fun `api 29 and 30 skip hosts with install privileges`() {
        listOf(29, 30).forEach { apiLevel ->
            assertNotNull(
                PackageManagerProbeHostPolicy.unsupportedReason(
                    apiLevel = apiLevel,
                    hasInstallPrivilege = true,
                    isDeviceOwner = false,
                    isProfileOwner = false,
                ),
            )
        }
    }

    @Test
    fun `api 29 and 30 skip device and profile owners without install permissions`() {
        listOf(29, 30).forEach { apiLevel ->
            assertNotNull(
                PackageManagerProbeHostPolicy.unsupportedReason(
                    apiLevel = apiLevel,
                    hasInstallPrivilege = false,
                    isDeviceOwner = true,
                    isProfileOwner = false,
                ),
            )
            assertNotNull(
                PackageManagerProbeHostPolicy.unsupportedReason(
                    apiLevel = apiLevel,
                    hasInstallPrivilege = false,
                    isDeviceOwner = false,
                    isProfileOwner = true,
                ),
            )
        }
    }

    @Test
    fun `api 31 keeps the explicit user action path for privileged and owner hosts`() {
        listOf(31, 32, 33, 34, 35, 36).forEach { apiLevel ->
            assertNull(
                PackageManagerProbeHostPolicy.unsupportedReason(
                    apiLevel = apiLevel,
                    hasInstallPrivilege = true,
                    isDeviceOwner = true,
                    isProfileOwner = true,
                ),
            )
        }
    }
}
