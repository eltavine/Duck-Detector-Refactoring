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

import org.junit.Assert.assertEquals
import org.junit.Test

class RootManagersIssueTest {
    @Test
    fun typedIssuesKeepTheCanonicalEnglishWordingVerbatim() {
        val expectations = listOf(
            RootManagersIssue.LauncherServiceUnavailable to "This device exposes no LauncherApps service.",
            RootManagersIssue.ProfileListDenied("SecurityException: denied") to
                "The platform denied the profile list: SecurityException: denied",
            RootManagersIssue.NoAccessibleProfiles to "The platform returned no accessible profiles.",
            RootManagersIssue.NoAccessibleProfileWithLauncherActivity to
                "No accessible profile returned a launcher activity.",
            RootManagersIssue.ProfileDenied(10, "SecurityException: profile denied") to
                "Profile 10 was denied: SecurityException: profile denied",
            RootManagersIssue.ProfileWithoutLauncherActivity(10) to
                "Profile 10 returned no launcher activity, so it was not observed.",
            RootManagersIssue.PackageSweepUnavailable("SecurityException: sweep denied") to
                "The installed-package sweep was unavailable: SecurityException: sweep denied",
            RootManagersIssue.ZygotePreloadFieldUnavailable to
                "The zygote preload field could not be resolved, so the zygote anchor was not read.",
            RootManagersIssue.CertificateReadFailures(3) to "3 app(s) returned no signing information.",
            RootManagersIssue.PayloadDirectoryFailures(2) to
                "2 native library director(ies) could not be read.",
            RootManagersIssue.Raw("IllegalStateException: boom") to "IllegalStateException: boom",
        )

        expectations.forEach { (issue, canonical) ->
            assertEquals(canonical, issue.canonicalEnglish())
        }
    }

    @Test
    fun installerDetailKeepsTheCanonicalEnglishWordingVerbatim() {
        val expectations = listOf(
            InstallerCanaryDetail.ResearchedPlatformRange to "Researched platform range: Android 13–17.",
            InstallerCanaryDetail.HostSignedAssetMissing to
                "A host-signed installer canary asset is not available.",
            InstallerCanaryDetail.UpdatePackagesPermissionMissing to
                "The host does not hold UPDATE_PACKAGES_WITHOUT_USER_ACTION.",
            InstallerCanaryDetail.SourceInstallAuthorizationUnavailable to
                "Source-install authorization is unavailable; no settings screen was opened.",
            InstallerCanaryDetail.AnotherProbeOwnsSession to "Another probe owns the installer session.",
            InstallerCanaryDetail.RateLimitCooldown(60) to
                "Wait at least 60 seconds between installation checks.",
            InstallerCanaryDetail.UnexpectedInstallationSuccess to
                "Unexpected installation success; disable this experiment.",
            InstallerCanaryDetail.InstallerStatus(4, -127) to
                "Installer returned status 4, legacy -127; no verified permission-owner result.",
            InstallerCanaryDetail.InstallerStatus(1, null) to
                "Installer returned status 1, legacy unavailable; no verified permission-owner result.",
            InstallerCanaryDetail.CallbackTimedOut to "Installer callback timed out.",
            InstallerCanaryDetail.Raw("IllegalStateException: boom") to "IllegalStateException: boom",
        )

        expectations.forEach { (detail, canonical) ->
            assertEquals(canonical, detail.canonicalEnglish())
        }
    }

    @Test
    fun evaluatedReportAlignsTypedKindsWithoutChangingCanonicalIssues() {
        val kinds = listOf(
            RootManagersIssue.ProfileListDenied("SecurityException: denied"),
            RootManagersIssue.CertificateReadFailures(2),
            RootManagersIssue.ZygotePreloadFieldUnavailable,
            RootManagersIssue.Raw("raw technical detail"),
        )
        val report = RootManagersReport.evaluated(
            entries = emptyList(),
            profileScans = emptyList(),
            coverage = RootManagersCoverage(),
            issues = kinds.map(RootManagersIssue::canonicalEnglish),
            issueKinds = kinds,
        )

        assertEquals(kinds.map(RootManagersIssue::canonicalEnglish), report.issues)
        assertEquals(kinds, report.issueKinds)
        assertEquals(kinds, report.typedIssues)
    }

    @Test
    fun reasonFactoriesPrefixTypedOrRawReasonsWhilePreservingSubIssues() {
        val typedReason = RootManagersIssue.ProfileListDenied("SecurityException: denied")
        val unavailable = RootManagersReport.unavailable(
            reason = typedReason,
            issues = listOf(RootManagersIssue.CertificateReadFailures(2).canonicalEnglish(), "legacy subissue"),
            issueKinds = listOf(RootManagersIssue.CertificateReadFailures(2)),
        )
        assertEquals(
            listOf(
                "The platform denied the profile list: SecurityException: denied",
                "2 app(s) returned no signing information.",
                "legacy subissue",
            ),
            unavailable.issues,
        )
        assertEquals(
            listOf(
                typedReason,
                RootManagersIssue.CertificateReadFailures(2),
                RootManagersIssue.Raw("legacy subissue"),
            ),
            unavailable.typedIssues,
        )

        val undecidable = RootManagersReport.undecidable(RootManagersIssue.NoAccessibleProfiles)
        assertEquals(listOf("The platform returned no accessible profiles."), undecidable.issues)
        assertEquals(listOf<RootManagersIssue>(RootManagersIssue.NoAccessibleProfiles), undecidable.typedIssues)

        val raw = RootManagersReport.undecidable("raw legacy reason")
        assertEquals(listOf("raw legacy reason"), raw.issues)
        assertEquals(listOf<RootManagersIssue>(RootManagersIssue.Raw("raw legacy reason")), raw.typedIssues)
    }

    @Test
    fun rawFailuresAndRelabelledCopiesNeverBorrowTypedMeaning() {
        val failed = RootManagersReport.failed("IllegalStateException: boom")
        assertEquals(listOf("IllegalStateException: boom"), failed.issues)
        assertEquals(
            listOf<RootManagersIssue>(RootManagersIssue.Raw("IllegalStateException: boom")),
            failed.typedIssues,
        )

        val typed = RootManagersReport.evaluated(
            entries = emptyList(),
            profileScans = emptyList(),
            coverage = RootManagersCoverage(),
            issues = listOf(RootManagersIssue.NoAccessibleProfiles.canonicalEnglish()),
            issueKinds = listOf(RootManagersIssue.NoAccessibleProfiles),
        )
        val relabelled = typed.copy(issues = listOf("raw replacement"))
        assertEquals(listOf("raw replacement"), relabelled.issues)
        assertEquals(listOf<RootManagersIssue>(RootManagersIssue.Raw("raw replacement")), relabelled.typedIssues)

        val rawOnly = RootManagersReport.evaluated(
            entries = emptyList(),
            profileScans = emptyList(),
            coverage = RootManagersCoverage(),
            issues = listOf("raw first", "raw second"),
        )
        assertEquals(
            listOf<RootManagersIssue>(
                RootManagersIssue.Raw("raw first"),
                RootManagersIssue.Raw("raw second"),
            ),
            rawOnly.typedIssues,
        )
    }
}
