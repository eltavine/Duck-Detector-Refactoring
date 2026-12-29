/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.networkrisk.presentation

import com.eltavine.duckdetector.capability.packageinventory.domain.InstalledPackageVisibility
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.networkrisk.domain.ClientIdentity
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkClientEvidence
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkClientInventory
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkObservation
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkRiskReport
import com.eltavine.duckdetector.features.networkrisk.domain.ObservationState
import com.eltavine.duckdetector.features.networkrisk.domain.ProbeFailure
import com.eltavine.duckdetector.features.networkrisk.domain.ProxyDeployment
import com.eltavine.duckdetector.features.networkrisk.domain.ProxyModuleEvidence
import com.eltavine.duckdetector.features.networkrisk.domain.SampleConsistency
import com.eltavine.duckdetector.features.networkrisk.presentation.copy.NetworkRiskCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkRiskEvidenceCopyRowsTest {

    @Test
    fun `client rows keep package name display name visibility and version raw`() {
        val report = plainReport().copy(
            clients = NetworkClientInventory(
                InstalledPackageVisibility.RESTRICTED,
                ObservationState.OBSERVED,
                listOf(
                    NetworkClientEvidence(
                        packageName = "com.example.signed",
                        displayName = "Signed Client",
                        state = ObservationState.OBSERVED,
                        identity = ClientIdentity.SIGNATURE_VERIFIED,
                        version = "9.8.7",
                        signingState = ObservationState.OBSERVED,
                    ),
                    NetworkClientEvidence(
                        packageName = "com.example.unverified",
                        displayName = "Unverified Client",
                        state = ObservationState.NOT_OBSERVED,
                        identity = ClientIdentity.IDENTITY_UNVERIFIED,
                        version = null,
                        signingState = ObservationState.PERMISSION_LIMITED,
                        signingFailure = ProbeFailure.ACCESS_DENIED,
                    ),
                ),
            ),
        )
        val rows = report.clientCopyRows()
        assertEquals(3, rows.size)

        assertEquals(tMsg(NetworkRiskCopyKey.ROW_PACKAGE_VISIBILITY), rows[0].label)
        assertEquals(rawUi("RESTRICTED"), rows[0].value)
        assertEquals(tMsg(NetworkRiskCopyKey.DETAIL_PACKAGE_VISIBILITY, tNested(rawUi("RESTRICTED"))), rows[0].detail)
        assertInfo(rows[0].status, InfoKind.SUPPORT)

        assertEquals(rawUi("Signed Client"), rows[1].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_OBSERVED), rows[1].value)
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.DETAIL_CLIENT,
                tNested(rawUi("com.example.signed")),
                tNested(tMsg(NetworkRiskCopyKey.IDENTITY_SIGNATURE_VERIFIED)),
                tNested(tMsg(NetworkRiskCopyKey.STATE_OBSERVED)),
                tNested(rawUi("")),
                tNested(rawUi("9.8.7")),
            ),
            rows[1].detail,
        )
        assertWarning(rows[1].status)

        assertEquals(rawUi("Unverified Client"), rows[2].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_NOT_OBSERVED), rows[2].value)
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.DETAIL_CLIENT,
                tNested(rawUi("com.example.unverified")),
                tNested(tMsg(NetworkRiskCopyKey.IDENTITY_UNVERIFIED)),
                tNested(tMsg(NetworkRiskCopyKey.STATE_PERMISSION_LIMITED)),
                tNested(tMsg(NetworkRiskCopyKey.FAILURE_ACCESS_DENIED)),
                tNested(tMsg(NetworkRiskCopyKey.VALUE_UNKNOWN_LOWER)),
            ),
            rows[2].detail,
        )
        assertInfo(rows[2].status, InfoKind.SUPPORT)
    }

    @Test
    fun `unavailable inventory reports platform error and missing inventory has no rows`() {
        val unavailable = plainReport().copy(
            clients = NetworkClientInventory(
                InstalledPackageVisibility.RESTRICTED,
                ObservationState.UNAVAILABLE,
                emptyList(),
            ),
        ).clientCopyRows()
        assertEquals(1, unavailable.size)
        assertEquals(rawUi("RESTRICTED"), unavailable[0].value)
        assertEquals(
            tMsg(NetworkRiskCopyKey.DETAIL_PACKAGE_VISIBILITY, tNested(rawUi("RESTRICTED"))),
            unavailable[0].detail,
        )
        assertInfo(unavailable[0].status, InfoKind.ERROR)

        assertTrue(plainReport().copy(clients = null).clientCopyRows().isEmpty())
        assertTrue(plainReport().clientCopyRows().size == 1)
    }

    @Test
    fun `client observation state and signing failure decide warning versus error`() {
        val warningFailure = plainReport().copy(
            clients = NetworkClientInventory(
                InstalledPackageVisibility.RESTRICTED,
                ObservationState.OBSERVED,
                listOf(
                    NetworkClientEvidence(
                        "com.example.pkg",
                        "Display",
                        ObservationState.OBSERVED,
                        ClientIdentity.IDENTITY_UNVERIFIED,
                        "1.0",
                        ObservationState.UNAVAILABLE,
                        ProbeFailure.PLATFORM_FAILURE,
                    ),
                ),
            ),
        ).clientCopyRows()
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_OBSERVED), warningFailure[1].value)
        assertWarning(warningFailure[1].status)
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.DETAIL_CLIENT,
                tNested(rawUi("com.example.pkg")),
                tNested(tMsg(NetworkRiskCopyKey.IDENTITY_UNVERIFIED)),
                tNested(tMsg(NetworkRiskCopyKey.STATE_UNAVAILABLE)),
                tNested(tMsg(NetworkRiskCopyKey.FAILURE_PLATFORM_FAILURE)),
                tNested(rawUi("1.0")),
            ),
            warningFailure[1].detail,
        )

        val failedRead = plainReport().copy(
            clients = NetworkClientInventory(
                InstalledPackageVisibility.RESTRICTED,
                ObservationState.OBSERVED,
                listOf(
                    NetworkClientEvidence(
                        "com.example.pkg",
                        "Display",
                        ObservationState.UNAVAILABLE,
                        ClientIdentity.IDENTITY_UNVERIFIED,
                        null,
                        ObservationState.UNAVAILABLE,
                        ProbeFailure.READ_LIMIT,
                    ),
                ),
            ),
        ).clientCopyRows()
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_UNAVAILABLE), failedRead[1].value)
        assertInfo(failedRead[1].status, InfoKind.ERROR)
    }

    @Test
    fun `module rows map names metadata and fixed unavailable service rows`() {
        val rows = richReport().moduleCopyRows()
        assertEquals(6, rows.size)

        val box = tMsg(NetworkRiskCopyKey.MODULE_NAME_BOX4MAGISK)
        assertEquals(tMsg(NetworkRiskCopyKey.ROW_MODULE_DEPLOYMENT_TRACE, tNested(box)), rows[0].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_OBSERVED), rows[0].value)
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.DETAIL_MODULE_DEPLOYMENT,
                tNested(rawUi("v5.0.1")),
                tNested(rawUi("")),
            ),
            rows[0].detail,
        )
        assertWarning(rows[0].status)
        assertEquals(tMsg(NetworkRiskCopyKey.ROW_MODULE_SERVICE_RESPONSE, tNested(box)), rows[1].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_UNAVAILABLE), rows[1].value)
        assertEquals(tMsg(NetworkRiskCopyKey.DETAIL_MODULE_SERVICE), rows[1].detail)
        assertInfo(rows[1].status, InfoKind.SUPPORT)
        assertEquals(tMsg(NetworkRiskCopyKey.ROW_MODULE_TRAFFIC_EFFECT, tNested(box)), rows[2].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_UNAVAILABLE), rows[2].value)
        assertEquals(tMsg(NetworkRiskCopyKey.DETAIL_MODULE_TRAFFIC), rows[2].detail)
        assertInfo(rows[2].status, InfoKind.SUPPORT)

        val root = tMsg(NetworkRiskCopyKey.MODULE_NAME_BOX_FOR_ROOT)
        assertEquals(tMsg(NetworkRiskCopyKey.ROW_MODULE_DEPLOYMENT_TRACE, tNested(root)), rows[3].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_UNAVAILABLE), rows[3].value)
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.DETAIL_MODULE_DEPLOYMENT,
                tNested(tMsg(NetworkRiskCopyKey.VALUE_UNKNOWN_LOWER)),
                tNested(tMsg(NetworkRiskCopyKey.FAILURE_INVALID_METADATA)),
            ),
            rows[3].detail,
        )
        assertInfo(rows[3].status, InfoKind.ERROR)
        assertEquals(tMsg(NetworkRiskCopyKey.ROW_MODULE_SERVICE_RESPONSE, tNested(root)), rows[4].label)
        assertEquals(tMsg(NetworkRiskCopyKey.ROW_MODULE_TRAFFIC_EFFECT, tNested(root)), rows[5].label)

        assertTrue(plainReport().moduleCopyRows().isEmpty())
        val single = plainReport().copy(
            modules = listOf(
                ProxyModuleEvidence(
                    ProxyDeployment.BOX_FOR_ROOT,
                    NetworkObservation(ObservationState.PERMISSION_LIMITED, failure = ProbeFailure.ACCESS_DENIED),
                ),
            ),
        ).moduleCopyRows()
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.DETAIL_MODULE_DEPLOYMENT,
                tNested(tMsg(NetworkRiskCopyKey.VALUE_UNKNOWN_LOWER)),
                tNested(tMsg(NetworkRiskCopyKey.FAILURE_ACCESS_DENIED)),
            ),
            single[0].detail,
        )
        assertInfo(single[0].status, InfoKind.SUPPORT)
    }

    @Test
    fun `scan rows report repeated sample with plural counts and fixed checks`() {
        val rows = plainReport().scanCopyRows()
        assertEquals(4, rows.size)
        assertEquals(tMsg(NetworkRiskCopyKey.ROW_SAMPLE_CONSISTENCY), rows[0].label)
        assertEquals(tMsg(NetworkRiskCopyKey.VALUE_REPEATED_SAMPLE), rows[0].value)
        assertEquals(
            tPlural(
                NetworkRiskCopyKey.SAMPLE_CONSISTENCY_DETAIL,
                2,
                TextArg.Count(2),
                TextArg.Count(120),
                tNested(rawUi("1000")),
            ),
            rows[0].detail,
        )
        assertInfo(rows[0].status, InfoKind.SUPPORT)

        assertEquals(tMsg(NetworkRiskCopyKey.ROW_ACTIVE_TESTS), rows[1].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_UNAVAILABLE), rows[1].value)
        assertEquals(tMsg(NetworkRiskCopyKey.DETAIL_ACTIVE_TESTS), rows[1].detail)
        assertInfo(rows[1].status, InfoKind.SUPPORT)
        assertEquals(tMsg(NetworkRiskCopyKey.ROW_ROUTING_COVERAGE), rows[2].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_UNSUPPORTED), rows[2].value)
        assertEquals(tMsg(NetworkRiskCopyKey.DETAIL_ROUTING_COVERAGE), rows[2].detail)
        assertInfo(rows[2].status, InfoKind.SUPPORT)
        assertEquals(tMsg(NetworkRiskCopyKey.ROW_EXPORT_PRIVACY), rows[3].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_OBSERVED), rows[3].value)
        assertEquals(tMsg(NetworkRiskCopyKey.DETAIL_EXPORT_PRIVACY), rows[3].detail)
        assertInfo(rows[3].status, InfoKind.SUPPORT)
    }

    @Test
    fun `changed sample and missing window map inconclusive or omit the sample row`() {
        val changed = plainReport().copy(
            network = window(plainSnapshot(), SampleConsistency.CHANGED, startedAtEpochMs = 9L, durationMs = 5L, attempts = 1),
        ).scanCopyRows()
        assertEquals(4, changed.size)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_INCONCLUSIVE), changed[0].value)
        assertEquals(
            tPlural(
                NetworkRiskCopyKey.SAMPLE_CONSISTENCY_DETAIL,
                1,
                TextArg.Count(1),
                TextArg.Count(5),
                tNested(rawUi("9")),
            ),
            changed[0].detail,
        )
        assertInfo(changed[0].status, InfoKind.SUPPORT)

        val noWindow = NetworkRiskReport.loading().scanCopyRows()
        assertEquals(3, noWindow.size)
        assertEquals(tMsg(NetworkRiskCopyKey.ROW_ACTIVE_TESTS), noWindow[0].label)
        assertEquals(tMsg(NetworkRiskCopyKey.ROW_ROUTING_COVERAGE), noWindow[1].label)
        assertEquals(tMsg(NetworkRiskCopyKey.ROW_EXPORT_PRIVACY), noWindow[2].label)

        val rich = richReport().scanCopyRows()
        assertEquals(
            tPlural(
                NetworkRiskCopyKey.SAMPLE_CONSISTENCY_DETAIL,
                3,
                TextArg.Count(3),
                TextArg.Count(500),
                tNested(rawUi("1234567")),
            ),
            rich[0].detail,
        )
        assertEquals(3, (rich[0].detail as com.eltavine.duckdetector.core.copy.UiText.Plural).count)
    }
}
