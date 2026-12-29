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

package com.eltavine.duckdetector.features.rootmanagers.domain

/**
 * Typed meaning of the installer canary observation's canonical detail.
 *
 * [canonicalEnglish] stays verbatim in reports, exports and hidden diagnostics. [Raw] keeps a
 * failure name, exception message or other technical text literal.
 */
sealed interface InstallerCanaryDetail {
    fun canonicalEnglish(): String

    data object ResearchedPlatformRange : InstallerCanaryDetail {
        override fun canonicalEnglish(): String = "Researched platform range: Android 13–17."
    }

    data object HostSignedAssetMissing : InstallerCanaryDetail {
        override fun canonicalEnglish(): String = "A host-signed installer canary asset is not available."
    }

    data object UpdatePackagesPermissionMissing : InstallerCanaryDetail {
        override fun canonicalEnglish(): String =
            "The host does not hold UPDATE_PACKAGES_WITHOUT_USER_ACTION."
    }

    data object SourceInstallAuthorizationUnavailable : InstallerCanaryDetail {
        override fun canonicalEnglish(): String =
            "Source-install authorization is unavailable; no settings screen was opened."
    }

    data object AnotherProbeOwnsSession : InstallerCanaryDetail {
        override fun canonicalEnglish(): String = "Another probe owns the installer session."
    }

    data class RateLimitCooldown(val seconds: Int) : InstallerCanaryDetail {
        override fun canonicalEnglish(): String = "Wait at least $seconds seconds between installation checks."
    }

    data object UnexpectedInstallationSuccess : InstallerCanaryDetail {
        override fun canonicalEnglish(): String =
            "Unexpected installation success; disable this experiment."
    }

    data class InstallerStatus(val publicStatus: Int, val legacyStatus: Int?) : InstallerCanaryDetail {
        override fun canonicalEnglish(): String =
            "Installer returned status $publicStatus, legacy ${legacyStatus ?: "unavailable"}; " +
                "no verified permission-owner result."
    }

    data object CallbackTimedOut : InstallerCanaryDetail {
        override fun canonicalEnglish(): String = "Installer callback timed out."
    }

    data class Raw(val text: String) : InstallerCanaryDetail {
        override fun canonicalEnglish(): String = text
    }
}
