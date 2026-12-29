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

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.rootmanagers.domain.InstallerCanaryDetail
import com.eltavine.duckdetector.features.rootmanagers.domain.InstallerCanaryLocation
import com.eltavine.duckdetector.features.rootmanagers.domain.InstallerCanaryObservation
import com.eltavine.duckdetector.features.rootmanagers.domain.InstallerCanaryState
import com.eltavine.duckdetector.features.rootmanagers.presentation.installerCanaryDiagnostic
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.assertLiteral
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.assertStatus
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.count
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.messageOf
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.nested
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class InstallerCanaryCopyMapperTest {
    @Test
    fun everyCanaryStateMapsToItsOwnTypedValueAndStatus() {
        val expected = linkedMapOf(
            InstallerCanaryState.DISABLED to RootManagersCopyKey.VALUE_DISABLED,
            InstallerCanaryState.UNSUPPORTED to RootManagersCopyKey.VALUE_UNSUPPORTED_PLATFORM,
            InstallerCanaryState.UNAVAILABLE to RootManagersCopyKey.VALUE_UNAVAILABLE,
            InstallerCanaryState.USER_ACTION_REQUIRED to
                RootManagersCopyKey.VALUE_INSTALLATION_AUTHORIZATION_REQUIRED,
            InstallerCanaryState.THROTTLED to RootManagersCopyKey.VALUE_RATE_LIMITED,
            InstallerCanaryState.TIMED_OUT to RootManagersCopyKey.VALUE_TIMED_OUT,
            InstallerCanaryState.INCONCLUSIVE to RootManagersCopyKey.VALUE_INCONCLUSIVE,
            InstallerCanaryState.UNEXPECTED_SUCCESS to
                RootManagersCopyKey.VALUE_UNEXPECTED_SUCCESS_EXPERIMENT_DISABLED,
            InstallerCanaryState.PERMISSION_OWNER_OBSERVED to
                RootManagersCopyKey.VALUE_PERMISSION_OWNER_OBSERVED,
            InstallerCanaryState.PERMISSION_NOT_OBSERVED to
                RootManagersCopyKey.VALUE_PERMISSION_CONFLICT_NOT_OBSERVED,
        )
        for ((state, key) in expected) {
            val observation = InstallerCanaryObservation(state = state)
            val rows = installerCanaryRowsCopy(observation)

            assertEquals(1, rows.size)
            val row = rows.single()
            messageOf(row.label, RootManagersCopyKey.LABEL_INSTALLER_PERMISSION_PROBE)
            messageOf(row.value, key)
            val infoKind = if (state == InstallerCanaryState.UNEXPECTED_SUCCESS) InfoKind.ERROR else InfoKind.SUPPORT
            assertStatus(DetectorStatus.info(infoKind), row.status)
            assertNull(row.detail)
            assertEquals(false, row.detailMonospace)
            assertEquals(installerCanaryDiagnostic(observation), row.hiddenCopyText)
        }
    }

    @Test
    fun ownerRowsKeepRawOwnerAndCoordinatesWhileLocalizingFixedCopy() {
        val observation = InstallerCanaryObservation(
            state = InstallerCanaryState.PERMISSION_OWNER_OBSERVED,
            ownerPackageName = "com.example.owner",
            detail = "raw registry detail E_X",
            locations = listOf(
                InstallerCanaryLocation(userId = 0, uid = 10001),
                InstallerCanaryLocation(userId = 10, uid = 10002),
            ),
            directoryErrors = mapOf(13 to 2),
        )

        val rows = installerCanaryRowsCopy(observation)

        assertEquals(3, rows.size)
        val probe = rows[0]
        messageOf(probe.label, RootManagersCopyKey.LABEL_INSTALLER_PERMISSION_PROBE)
        messageOf(probe.value, RootManagersCopyKey.VALUE_PERMISSION_OWNER_OBSERVED)
        assertEquals(UiText.Literal("raw registry detail E_X"), probe.detail)
        assertEquals(false, probe.detailMonospace)
        val raw = installerCanaryDiagnostic(observation)
        assertEquals(raw, probe.hiddenCopyText)
        assertTrue(raw.contains("Registry owner: com.example.owner (identity unverified)"))
        assertTrue(raw.contains("raw registry detail E_X"))
        assertTrue(raw.contains("Directory observation: user=10, uid=10002, appId=10002"))
        assertTrue(raw.contains("Directory errno counts: {13=2}"))

        val owner = rows[1]
        messageOf(owner.label, RootManagersCopyKey.LABEL_CANDIDATE_PERMISSION_OWNER)
        assertLiteral(owner.value, "com.example.owner")
        messageOf(requireNotNull(owner.detail), RootManagersCopyKey.DETAIL_IDENTITY_UNVERIFIED)
        assertStatus(DetectorStatus.info(InfoKind.SUPPORT), owner.status)
        assertEquals(raw, owner.hiddenCopyText)

        val coordinates = rows[2]
        messageOf(coordinates.label, RootManagersCopyKey.LABEL_OWNER_DIRECTORY_COORDINATES)
        assertLiteral(coordinates.value, "user 0 · UID 10001; user 10 · UID 10002")
        messageOf(requireNotNull(coordinates.detail), RootManagersCopyKey.DETAIL_USER_IDS_SEARCHED)
        assertStatus(DetectorStatus.info(InfoKind.SUPPORT), coordinates.status)
        assertEquals(raw, coordinates.hiddenCopyText)
    }

    @Test
    fun ownerWithoutLocationsUsesLocalizedNotObservableValue() {
        val observation = InstallerCanaryObservation(
            state = InstallerCanaryState.PERMISSION_OWNER_OBSERVED,
            ownerPackageName = "com.example.owner",
        )
        val rows = installerCanaryRowsCopy(observation)

        assertEquals(3, rows.size)
        val coordinates = rows[2]
        messageOf(coordinates.label, RootManagersCopyKey.LABEL_OWNER_DIRECTORY_COORDINATES)
        val value = messageOf(coordinates.value, RootManagersCopyKey.VALUE_NOT_OBSERVABLE)
        assertTrue(value.args.isEmpty())
        messageOf(requireNotNull(coordinates.detail), RootManagersCopyKey.DETAIL_USER_IDS_SEARCHED)
    }

    @Test
    fun locationsWithoutOwnerDoNotAddCandidateRows() {
        val observation = InstallerCanaryObservation(
            state = InstallerCanaryState.PERMISSION_NOT_OBSERVED,
            locations = listOf(InstallerCanaryLocation(0, 10001)),
        )
        val rows = installerCanaryRowsCopy(observation)

        assertEquals(1, rows.size)
        val row = rows.single()
        messageOf(row.value, RootManagersCopyKey.VALUE_PERMISSION_CONFLICT_NOT_OBSERVED)
        assertNull(row.detail)
        assertTrue(row.hiddenCopyText?.contains("Directory observation: user=0, uid=10001, appId=10001") == true)
    }

    @Test
    fun disabledDiagnosticKeepsCanonicalTechnicalIdentifier() {
        val observation = InstallerCanaryObservation()
        val expected = listOf(
            "Installer permission-owner observation: DISABLED",
            "Candidate permission: me.weishu.kernelsu.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
            "A rebuilt permission may differ; no result establishes root access or execution history.",
        ).joinToString("\n")

        assertEquals(expected, installCanaryFirstRow(observation).hiddenCopyText)
    }

    @Test
    fun fixedTypedDetailsMapToTheirOwnCopyKeysWithoutArguments() {
        val expected = listOf(
            InstallerCanaryDetail.ResearchedPlatformRange to
                RootManagersCopyKey.CANARY_DETAIL_RESEARCHED_PLATFORM_RANGE,
            InstallerCanaryDetail.HostSignedAssetMissing to
                RootManagersCopyKey.CANARY_DETAIL_HOST_SIGNED_ASSET_MISSING,
            InstallerCanaryDetail.UpdatePackagesPermissionMissing to
                RootManagersCopyKey.CANARY_DETAIL_UPDATE_PACKAGES_PERMISSION_MISSING,
            InstallerCanaryDetail.SourceInstallAuthorizationUnavailable to
                RootManagersCopyKey.CANARY_DETAIL_SOURCE_INSTALL_AUTHORIZATION_UNAVAILABLE,
            InstallerCanaryDetail.AnotherProbeOwnsSession to
                RootManagersCopyKey.CANARY_DETAIL_ANOTHER_PROBE_OWNS_SESSION,
            InstallerCanaryDetail.UnexpectedInstallationSuccess to
                RootManagersCopyKey.CANARY_DETAIL_UNEXPECTED_INSTALLATION_SUCCESS,
            InstallerCanaryDetail.CallbackTimedOut to
                RootManagersCopyKey.CANARY_DETAIL_CALLBACK_TIMED_OUT,
        )
        for ((kind, key) in expected) {
            val observation = InstallerCanaryObservation(
                state = InstallerCanaryState.UNAVAILABLE,
                detail = kind.canonicalEnglish(),
                detailKind = kind,
            )
            val row = installCanaryFirstRow(observation)
            val detail = messageOf(requireNotNull(row.detail), key)
            assertTrue(detail.args.isEmpty())
            assertEquals(false, row.detailMonospace)
            val raw = requireNotNull(row.hiddenCopyText)
            assertEquals(installerCanaryDiagnostic(observation), raw)
            assertTrue(raw.contains(kind.canonicalEnglish()))
        }
    }

    @Test
    fun parameterizedTypedDetailsPassNumbersThroughCountArguments() {
        val cooldown = InstallerCanaryDetail.RateLimitCooldown(60)
        val cooldownRow = installCanaryFirstRow(
            InstallerCanaryObservation(
                state = InstallerCanaryState.THROTTLED,
                detail = cooldown.canonicalEnglish(),
                detailKind = cooldown,
            ),
        )
        val cooldownDetail = messageOf(
            requireNotNull(cooldownRow.detail),
            RootManagersCopyKey.CANARY_DETAIL_RATE_LIMIT_COOLDOWN,
        )
        assertEquals(60L, count(cooldownDetail.args.single()))

        val legacyKnown = InstallerCanaryDetail.InstallerStatus(publicStatus = 4, legacyStatus = -127)
        val knownRow = installCanaryFirstRow(
            InstallerCanaryObservation(
                state = InstallerCanaryState.INCONCLUSIVE,
                detail = legacyKnown.canonicalEnglish(),
                detailKind = legacyKnown,
            ),
        )
        val knownDetail = messageOf(
            requireNotNull(knownRow.detail),
            RootManagersCopyKey.CANARY_DETAIL_INSTALLER_STATUS,
        )
        assertEquals(listOf(4L, -127L), knownDetail.args.map(::count))
        assertTrue(knownRow.hiddenCopyText?.contains(legacyKnown.canonicalEnglish()) == true)

        val legacyMissing = InstallerCanaryDetail.InstallerStatus(publicStatus = 1, legacyStatus = null)
        val missingRow = installCanaryFirstRow(
            InstallerCanaryObservation(
                state = InstallerCanaryState.INCONCLUSIVE,
                detail = legacyMissing.canonicalEnglish(),
                detailKind = legacyMissing,
            ),
        )
        val missingDetail = messageOf(
            requireNotNull(missingRow.detail),
            RootManagersCopyKey.CANARY_DETAIL_INSTALLER_STATUS,
        )
        assertEquals(2, missingDetail.args.size)
        assertEquals(1L, count(missingDetail.args[0]))
        val legacyUnavailable = messageOf(nested(missingDetail.args[1]), RootManagersCopyKey.VALUE_UNAVAILABLE)
        assertTrue(legacyUnavailable.args.isEmpty())
    }

    @Test
    fun rawMissingOrStaleDetailKindsStayLiteralInsteadOfBorrowingTypedCopy() {
        val raw = InstallerCanaryDetail.Raw("raw canary failure E_X")
        val rawRow = installCanaryFirstRow(
            InstallerCanaryObservation(
                state = InstallerCanaryState.UNAVAILABLE,
                detail = raw.canonicalEnglish(),
                detailKind = raw,
            ),
        )
        assertLiteral(requireNotNull(rawRow.detail), "raw canary failure E_X")

        val noKind = installCanaryFirstRow(
            InstallerCanaryObservation(state = InstallerCanaryState.UNAVAILABLE, detail = "legacy raw detail"),
        )
        assertLiteral(requireNotNull(noKind.detail), "legacy raw detail")

        val canonicalWithoutKind = installCanaryFirstRow(
            InstallerCanaryObservation(
                state = InstallerCanaryState.TIMED_OUT,
                detail = InstallerCanaryDetail.CallbackTimedOut.canonicalEnglish(),
            ),
        )
        assertLiteral(
            requireNotNull(canonicalWithoutKind.detail),
            InstallerCanaryDetail.CallbackTimedOut.canonicalEnglish(),
        )

        val stale = installCanaryFirstRow(
            InstallerCanaryObservation(
                state = InstallerCanaryState.TIMED_OUT,
                detail = "raw detail from a different path E_X",
                detailKind = InstallerCanaryDetail.CallbackTimedOut,
            ),
        )
        assertLiteral(requireNotNull(stale.detail), "raw detail from a different path E_X")

        val absent = installCanaryFirstRow(
            InstallerCanaryObservation(
                state = InstallerCanaryState.TIMED_OUT,
                detail = null,
                detailKind = InstallerCanaryDetail.CallbackTimedOut,
            ),
        )
        assertNull(absent.detail)
    }

    private fun installCanaryFirstRow(
        observation: InstallerCanaryObservation,
    ) = installerCanaryRowsCopy(observation).single()
}
