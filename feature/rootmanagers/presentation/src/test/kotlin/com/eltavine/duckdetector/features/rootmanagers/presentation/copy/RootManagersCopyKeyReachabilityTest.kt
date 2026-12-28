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

package com.eltavine.duckdetector.features.rootmanagers.presentation.copy

import com.eltavine.duckdetector.capability.packageinventory.domain.InstalledPackageVisibility
import com.eltavine.duckdetector.features.rootmanagers.domain.CertificateFingerprint
import com.eltavine.duckdetector.features.rootmanagers.domain.InstallerCanaryDetail
import com.eltavine.duckdetector.features.rootmanagers.domain.InstallerCanaryLocation
import com.eltavine.duckdetector.features.rootmanagers.domain.InstallerCanaryObservation
import com.eltavine.duckdetector.features.rootmanagers.domain.InstallerCanaryState
import com.eltavine.duckdetector.features.rootmanagers.domain.ProfileScanState
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerAnchor
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerConfidence
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersEnumerationState
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersIssue
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersReport
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersStage
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.completeCoverage
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.entry
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.healthyReport
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.keysIn
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.scan
import org.junit.Assert.assertEquals
import org.junit.Test

class RootManagersCopyKeyReachabilityTest {
    private val mapper = RootManagersCardCopyMapper()

    @Test
    fun everyDeclaredCopyKeyIsProducedByTheMapperAndEveryProductionKeyIsDeclared() {
        val produced = scenarios().flatMapTo(mutableSetOf()) { keysIn(mapper.map(it)) }
        val undeclared = produced - RootManagersCopyKey.entries.toSet()
        val unreachable = RootManagersCopyKey.entries.toSet() - produced
        assertEquals(emptySet<RootManagersCopyKey>(), undeclared)
        assertEquals(emptySet<RootManagersCopyKey>(), unreachable)
    }

    private fun scenarios(): List<RootManagersReport> = buildList {
        add(RootManagersReport.loading())
        add(RootManagersReport.loading().copy(stage = RootManagersStage.FAILED))
        add(RootManagersReport.failed("raw failure detail"))
        val richEntry = entry(
            anchors = RootManagerAnchor.entries.toSet(),
            confidence = RootManagerConfidence.HIGH,
            certificate = CertificateFingerprint(32, "sha256:test"),
            payloads = setOf("libmanager.so"),
            hides = true,
        )
        add(healthyReport(entries = listOf(richEntry)))
        add(healthyReport(entries = listOf(entry(confidence = RootManagerConfidence.MEDIUM, hides = false))))
        add(healthyReport(entries = listOf(entry(confidence = RootManagerConfidence.LOW, hides = false))))
        add(healthyReport())
        add(healthyReport(issues = listOf("raw issue detail")))
        add(healthyReport(entries = listOf(entry(confidence = RootManagerConfidence.LOW, hides = false)),
            scans = listOf(scan(0, ProfileScanState.SEARCHED, appsChecked = 7), scan(10, ProfileScanState.EMPTY), scan(11, ProfileScanState.DENIED))))
        add(healthyReport().copy(enumerationState = RootManagersEnumerationState.UNAVAILABLE))
        add(healthyReport().copy(enumerationState = RootManagersEnumerationState.UNDECIDABLE))
        add(healthyReport().copy(
            installerCanary = InstallerCanaryObservation(state = InstallerCanaryState.UNSUPPORTED),
        ))
        add(healthyReport(scans = listOf(scan(0, ProfileScanState.SEARCHED))).copy(
            coverage = completeCoverage().copy(
                callerSelfObserved = false,
                packageVisibility = InstalledPackageVisibility.RESTRICTED,
                certificatesRead = 0,
                certificateReadFailures = 1,
            ),
            profileScans = listOf(
                scan(0, ProfileScanState.SEARCHED),
                scan(10, ProfileScanState.DENIED),
                scan(11, ProfileScanState.EMPTY),
            ),
        ))
        add(healthyReport().copy(
            coverage = completeCoverage().copy(
                callerSelfObserved = null,
                packageVisibility = InstalledPackageVisibility.UNKNOWN,
            ),
        ))
        add(healthyReport().copy(
            installerCanary = InstallerCanaryObservation(
                state = InstallerCanaryState.PERMISSION_OWNER_OBSERVED,
                ownerPackageName = "com.example.owner",
                detail = "raw observation",
                locations = listOf(InstallerCanaryLocation(0, 10123)),
            ),
        ))
        add(healthyReport().copy(
            installerCanary = InstallerCanaryObservation(
                state = InstallerCanaryState.PERMISSION_OWNER_OBSERVED,
                ownerPackageName = "com.example.owner",
            ),
        ))
        add(healthyReport().copy(
            installerCanary = InstallerCanaryObservation(
                state = InstallerCanaryState.PERMISSION_OWNER_OBSERVED,
            ),
        ))
        for (state in InstallerCanaryState.entries) {
            add(healthyReport().copy(installerCanary = InstallerCanaryObservation(state = state)))
        }
        val typedIssues = typedIssues()
        add(
            RootManagersReport.evaluated(
                entries = emptyList(),
                profileScans = listOf(scan()),
                coverage = completeCoverage(),
                issues = typedIssues.map(RootManagersIssue::canonicalEnglish),
                issueKinds = typedIssues,
            ),
        )
        add(RootManagersReport.unavailable(RootManagersIssue.ProfileListDenied("SecurityException: denied")))
        add(RootManagersReport.undecidable(RootManagersIssue.NoAccessibleProfiles))
        listOf<Pair<InstallerCanaryDetail, InstallerCanaryState>>(
            InstallerCanaryDetail.ResearchedPlatformRange to InstallerCanaryState.UNSUPPORTED,
            InstallerCanaryDetail.HostSignedAssetMissing to InstallerCanaryState.UNAVAILABLE,
            InstallerCanaryDetail.UpdatePackagesPermissionMissing to InstallerCanaryState.UNAVAILABLE,
            InstallerCanaryDetail.SourceInstallAuthorizationUnavailable to InstallerCanaryState.USER_ACTION_REQUIRED,
            InstallerCanaryDetail.AnotherProbeOwnsSession to InstallerCanaryState.THROTTLED,
            InstallerCanaryDetail.RateLimitCooldown(60) to InstallerCanaryState.THROTTLED,
            InstallerCanaryDetail.UnexpectedInstallationSuccess to InstallerCanaryState.UNEXPECTED_SUCCESS,
            InstallerCanaryDetail.InstallerStatus(4, -127) to InstallerCanaryState.INCONCLUSIVE,
            InstallerCanaryDetail.InstallerStatus(1, null) to InstallerCanaryState.INCONCLUSIVE,
            InstallerCanaryDetail.CallbackTimedOut to InstallerCanaryState.TIMED_OUT,
            InstallerCanaryDetail.Raw("raw canary failure") to InstallerCanaryState.UNAVAILABLE,
        ).forEach { (kind, state) ->
            add(
                healthyReport().copy(
                    installerCanary = InstallerCanaryObservation(
                        state = state,
                        detail = kind.canonicalEnglish(),
                        detailKind = kind,
                    ),
                ),
            )
        }
    }

    private fun typedIssues(): List<RootManagersIssue> = listOf(
        RootManagersIssue.LauncherServiceUnavailable,
        RootManagersIssue.ProfileListDenied("SecurityException: denied"),
        RootManagersIssue.NoAccessibleProfiles,
        RootManagersIssue.NoAccessibleProfileWithLauncherActivity,
        RootManagersIssue.ProfileDenied(10, "SecurityException: profile denied"),
        RootManagersIssue.ProfileWithoutLauncherActivity(10),
        RootManagersIssue.PackageSweepUnavailable("SecurityException: sweep denied"),
        RootManagersIssue.ZygotePreloadFieldUnavailable,
        RootManagersIssue.CertificateReadFailures(3),
        RootManagersIssue.PayloadDirectoryFailures(2),
        RootManagersIssue.Raw("raw technical issue"),
    )
}
