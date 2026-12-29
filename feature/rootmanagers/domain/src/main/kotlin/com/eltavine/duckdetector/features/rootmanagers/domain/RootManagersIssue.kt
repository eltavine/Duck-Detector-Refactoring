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
 * Typed meaning of one canonical Root Managers issue.
 *
 * [canonicalEnglish] preserves the report and export wording verbatim. [Raw] keeps technical text,
 * exception messages and diagnostics literal instead of presenting them as localizable copy.
 */
sealed interface RootManagersIssue {
    fun canonicalEnglish(): String

    data object LauncherServiceUnavailable : RootManagersIssue {
        override fun canonicalEnglish(): String = "This device exposes no LauncherApps service."
    }

    data class ProfileListDenied(val detail: String) : RootManagersIssue {
        override fun canonicalEnglish(): String = "The platform denied the profile list: $detail"
    }

    data object NoAccessibleProfiles : RootManagersIssue {
        override fun canonicalEnglish(): String = "The platform returned no accessible profiles."
    }

    data object NoAccessibleProfileWithLauncherActivity : RootManagersIssue {
        override fun canonicalEnglish(): String = "No accessible profile returned a launcher activity."
    }

    data class ProfileDenied(val profileUserId: Int, val detail: String) : RootManagersIssue {
        override fun canonicalEnglish(): String = "Profile $profileUserId was denied: $detail"
    }

    data class ProfileWithoutLauncherActivity(val profileUserId: Int) : RootManagersIssue {
        override fun canonicalEnglish(): String =
            "Profile $profileUserId returned no launcher activity, so it was not observed."
    }

    data class PackageSweepUnavailable(val detail: String) : RootManagersIssue {
        override fun canonicalEnglish(): String = "The installed-package sweep was unavailable: $detail"
    }

    data object ZygotePreloadFieldUnavailable : RootManagersIssue {
        override fun canonicalEnglish(): String =
            "The zygote preload field could not be resolved, so the zygote anchor was not read."
    }

    data class CertificateReadFailures(val count: Int) : RootManagersIssue {
        override fun canonicalEnglish(): String = "$count app(s) returned no signing information."
    }

    data class PayloadDirectoryFailures(val count: Int) : RootManagersIssue {
        override fun canonicalEnglish(): String = "$count native library director(ies) could not be read."
    }

    data class Raw(val text: String) : RootManagersIssue {
        override fun canonicalEnglish(): String = text
    }
}
