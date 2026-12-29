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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.networkrisk.domain.AddressFamily
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkObservation
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkTransport
import com.eltavine.duckdetector.features.networkrisk.domain.ObservationState
import com.eltavine.duckdetector.features.networkrisk.domain.ProbeFailure
import com.eltavine.duckdetector.features.networkrisk.domain.ProxyConfiguration
import com.eltavine.duckdetector.features.networkrisk.domain.ProxyKind
import com.eltavine.duckdetector.features.networkrisk.domain.ProxySourceCheck
import com.eltavine.duckdetector.features.networkrisk.domain.ProxySourceComparison
import com.eltavine.duckdetector.features.networkrisk.domain.SampleConsistency
import com.eltavine.duckdetector.features.networkrisk.domain.VisibleNetwork
import com.eltavine.duckdetector.features.networkrisk.presentation.copy.NetworkRiskCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkRiskContextCopyRowsTest {

    @Test
    fun `plain window maps roles handles transports and interface with raw literals`() {
        val rows = plainWindow().networkCopyRows()
        assertEquals(5, rows.size)

        assertEquals(tMsg(NetworkRiskCopyKey.ROW_CALLER_DEFAULT_NETWORK), rows[0].label)
        assertEquals(
            tMsg(NetworkRiskCopyKey.VALUE_WITH_LOCAL_HANDLE, tNested(tMsg(NetworkRiskCopyKey.STATE_OBSERVED)), tNested(rawUi("100"))),
            rows[0].value,
        )
        assertEquals(tMsg(NetworkRiskCopyKey.DETAIL_CALLER_DEFAULT_NETWORK, tNested(rawUi(""))), rows[0].detail)
        assertInfo(rows[0].status, InfoKind.SUPPORT)

        assertEquals(tMsg(NetworkRiskCopyKey.ROW_PROCESS_BINDING), rows[1].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_NOT_OBSERVED), rows[1].value)
        assertEquals(tMsg(NetworkRiskCopyKey.DETAIL_PROCESS_BINDING, tNested(rawUi(""))), rows[1].detail)
        assertInfo(rows[1].status, InfoKind.SUPPORT)

        assertEquals(tMsg(NetworkRiskCopyKey.ROW_VISIBLE_NETWORKS), rows[2].label)
        assertEquals(
            tPlural(
                NetworkRiskCopyKey.VISIBLE_NETWORKS_VALUE,
                1,
                tNested(tMsg(NetworkRiskCopyKey.STATE_OBSERVED)),
                TextArg.Count(1),
            ),
            rows[2].value,
        )
        assertEquals(tMsg(NetworkRiskCopyKey.DETAIL_VISIBLE_NETWORKS, tNested(rawUi(""))), rows[2].detail)
        assertInfo(rows[2].status, InfoKind.SUPPORT)

        assertEquals(tMsg(NetworkRiskCopyKey.ROW_NETWORK_TRANSPORTS, tNested(rawUi("1"))), rows[3].label)
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.TRANSPORTS_VALUE,
                tNested(tMsg(NetworkRiskCopyKey.STATE_OBSERVED)),
                tNested(rawUi("WIFI")),
            ),
            rows[3].value,
        )
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.DETAIL_NETWORK_TRANSPORTS,
                tNested(tMsg(NetworkRiskCopyKey.ROLE_CALLER_DEFAULT)),
                tNested(rawUi("")),
            ),
            rows[3].detail,
        )
        assertInfo(rows[3].status, InfoKind.SUPPORT)

        val routeSummary = tPlural(
            NetworkRiskCopyKey.ROUTE_SUMMARY,
            1,
            TextArg.Count(1),
            TextArg.Count(1),
            TextArg.Count(0),
            TextArg.Count(1),
        )
        assertEquals(tMsg(NetworkRiskCopyKey.ROW_NETWORK_INTERFACE, tNested(rawUi("1"))), rows[4].label)
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.INTERFACE_VALUE,
                tNested(tMsg(NetworkRiskCopyKey.STATE_OBSERVED)),
                tNested(rawUi("wlan0")),
                tNested(routeSummary),
            ),
            rows[4].value,
        )
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.DETAIL_NETWORK_INTERFACE,
                tNested(tMsg(NetworkRiskCopyKey.ROLE_CALLER_DEFAULT)),
                tNested(rawUi("")),
            ),
            rows[4].detail,
        )
        assertInfo(rows[4].status, InfoKind.SUPPORT)
    }

    @Test
    fun `rich window maps warning roles unavailable evidence and unnamed interface`() {
        val rows = richReport().network!!.networkCopyRows()
        assertEquals(9, rows.size)

        assertEquals(
            tPlural(
                NetworkRiskCopyKey.VISIBLE_NETWORKS_VALUE,
                3,
                tNested(tMsg(NetworkRiskCopyKey.STATE_OBSERVED)),
                TextArg.Count(3),
            ),
            rows[2].value,
        )

        assertEquals(tMsg(NetworkRiskCopyKey.ROW_NETWORK_TRANSPORTS, tNested(rawUi("1"))), rows[3].label)
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.TRANSPORTS_VALUE,
                tNested(tMsg(NetworkRiskCopyKey.STATE_OBSERVED)),
                tNested(rawUi("VPN, WIFI")),
            ),
            rows[3].value,
        )
        assertWarning(rows[3].status)
        assertTrue(rows[3].detail == tMsg(
            NetworkRiskCopyKey.DETAIL_NETWORK_TRANSPORTS,
            tNested(tMsg(NetworkRiskCopyKey.ROLE_CALLER_DEFAULT)),
            tNested(rawUi("")),
        ))

        val richRouteSummary = tPlural(
            NetworkRiskCopyKey.ROUTE_SUMMARY,
            2,
            TextArg.Count(2),
            TextArg.Count(1),
            TextArg.Count(1),
            TextArg.Count(1),
        )
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.INTERFACE_VALUE,
                tNested(tMsg(NetworkRiskCopyKey.STATE_OBSERVED)),
                tNested(rawUi("tun0")),
                tNested(richRouteSummary),
            ),
            rows[4].value,
        )
        assertInfo(rows[4].status, InfoKind.SUPPORT)

        assertEquals(
            tMsg(
                NetworkRiskCopyKey.TRANSPORTS_VALUE,
                tNested(tMsg(NetworkRiskCopyKey.STATE_UNAVAILABLE)),
                tNested(tMsg(NetworkRiskCopyKey.VALUE_UNKNOWN_LOWER)),
            ),
            rows[5].value,
        )
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.DETAIL_NETWORK_TRANSPORTS,
                tNested(tMsg(NetworkRiskCopyKey.ROLE_PROCESS_BOUND)),
                tNested(tMsg(NetworkRiskCopyKey.FAILURE_DISAPPEARED)),
            ),
            rows[5].detail,
        )
        assertInfo(rows[5].status, InfoKind.ERROR)

        assertEquals(tMsg(NetworkRiskCopyKey.STATE_NOT_OBSERVED), rows[6].value)
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.DETAIL_NETWORK_INTERFACE,
                tNested(tMsg(NetworkRiskCopyKey.ROLE_PROCESS_BOUND)),
                tNested(rawUi("")),
            ),
            rows[6].detail,
        )
        assertInfo(rows[6].status, InfoKind.SUPPORT)

        assertEquals(
            tMsg(
                NetworkRiskCopyKey.TRANSPORTS_VALUE,
                tNested(tMsg(NetworkRiskCopyKey.STATE_OBSERVED)),
                tNested(rawUi("CELLULAR")),
            ),
            rows[7].value,
        )
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.DETAIL_NETWORK_TRANSPORTS,
                tNested(tMsg(NetworkRiskCopyKey.ROLE_OTHER_VISIBLE)),
                tNested(rawUi("")),
            ),
            rows[7].detail,
        )

        val singleRoute = tPlural(
            NetworkRiskCopyKey.ROUTE_SUMMARY,
            1,
            TextArg.Count(1),
            TextArg.Count(1),
            TextArg.Count(0),
            TextArg.Count(1),
        )
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.INTERFACE_VALUE,
                tNested(tMsg(NetworkRiskCopyKey.STATE_OBSERVED)),
                tNested(tMsg(NetworkRiskCopyKey.VALUE_UNNAMED_INTERFACE)),
                tNested(singleRoute),
            ),
            rows[8].value,
        )
        assertInfo(rows[8].status, InfoKind.SUPPORT)
    }

    @Test
    fun `both roles apply to one network and plain comparison remains supported`() {
        val rows = plainWindow().copy(
            snapshot = plainSnapshot().copy(boundNetwork = NetworkObservation.observed(DEFAULT_HANDLE)),
        ).networkCopyRows()
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.DETAIL_NETWORK_TRANSPORTS,
                tNested(tMsg(NetworkRiskCopyKey.ROLES_CALLER_DEFAULT_PROCESS_BOUND)),
                tNested(rawUi("")),
            ),
            rows[3].detail,
        )
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.DETAIL_NETWORK_INTERFACE,
                tNested(tMsg(NetworkRiskCopyKey.ROLES_CALLER_DEFAULT_PROCESS_BOUND)),
                tNested(rawUi("")),
            ),
            rows[4].detail,
        )
    }

    @Test
    fun `changed consistency maps observation-derived rows to inconclusive`() {
        val changed = window(plainSnapshot(), SampleConsistency.CHANGED)
        val networkRows = changed.networkCopyRows()
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.VALUE_WITH_LOCAL_HANDLE,
                tNested(tMsg(NetworkRiskCopyKey.STATE_INCONCLUSIVE)),
                tNested(rawUi("100")),
            ),
            networkRows[0].value,
        )
        assertEquals(
            tPlural(
                NetworkRiskCopyKey.VISIBLE_NETWORKS_VALUE,
                1,
                tNested(tMsg(NetworkRiskCopyKey.STATE_INCONCLUSIVE)),
                TextArg.Count(1),
            ),
            networkRows[2].value,
        )
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.INTERFACE_VALUE,
                tNested(tMsg(NetworkRiskCopyKey.STATE_INCONCLUSIVE)),
                tNested(rawUi("wlan0")),
                tNested(
                    tPlural(
                        NetworkRiskCopyKey.ROUTE_SUMMARY,
                        1,
                        TextArg.Count(1),
                        TextArg.Count(1),
                        TextArg.Count(0),
                        TextArg.Count(1),
                    ),
                ),
            ),
            networkRows[4].value,
        )
        assertInfo(networkRows[3].status, InfoKind.SUPPORT)
        assertInfo(networkRows[4].status, InfoKind.SUPPORT)

        val proxyRows = changed.proxyCopyRows()
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_INCONCLUSIVE), proxyRows[0].value)
        assertEquals(tMsg(NetworkRiskCopyKey.DETAIL_DEFAULT_HTTP_PROXY, tNested(rawUi(""))), proxyRows[0].detail)
        assertInfo(proxyRows[0].status, InfoKind.SUPPORT)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_INCONCLUSIVE), proxyRows[1].value)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_INCONCLUSIVE), proxyRows[2].value)
        assertInfo(proxyRows[2].status, InfoKind.SUPPORT)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_INCONCLUSIVE), proxyRows[3].value)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_INCONCLUSIVE), proxyRows[4].value)
    }

    @Test
    fun `every observation state and probe failure maps to its fixed copy and status`() {
        val stateKeys = mapOf(
            ObservationState.OBSERVED to NetworkRiskCopyKey.STATE_OBSERVED,
            ObservationState.NOT_OBSERVED to NetworkRiskCopyKey.STATE_NOT_OBSERVED,
            ObservationState.UNAVAILABLE to NetworkRiskCopyKey.STATE_UNAVAILABLE,
            ObservationState.PERMISSION_LIMITED to NetworkRiskCopyKey.STATE_PERMISSION_LIMITED,
            ObservationState.UNSUPPORTED to NetworkRiskCopyKey.STATE_UNSUPPORTED,
            ObservationState.INCONCLUSIVE to NetworkRiskCopyKey.STATE_INCONCLUSIVE,
        )
        ObservationState.entries.forEach { state ->
            val window = window(plainSnapshot().copy(defaultNetwork = NetworkObservation(state)))
            val row = window.networkCopyRows().first()
            assertEquals(tMsg(stateKeys.getValue(state)), row.value)
            assertEquals(
                tMsg(NetworkRiskCopyKey.DETAIL_CALLER_DEFAULT_NETWORK, tNested(rawUi(""))),
                row.detail,
            )
            assertInfo(row.status, InfoKind.SUPPORT)
        }

        val failureKeys = mapOf(
            ProbeFailure.ACCESS_DENIED to NetworkRiskCopyKey.FAILURE_ACCESS_DENIED,
            ProbeFailure.PLATFORM_FAILURE to NetworkRiskCopyKey.FAILURE_PLATFORM_FAILURE,
            ProbeFailure.DISAPPEARED to NetworkRiskCopyKey.FAILURE_DISAPPEARED,
            ProbeFailure.READ_LIMIT to NetworkRiskCopyKey.FAILURE_READ_LIMIT,
            ProbeFailure.INVALID_METADATA to NetworkRiskCopyKey.FAILURE_INVALID_METADATA,
            ProbeFailure.NOT_EVALUATED to NetworkRiskCopyKey.FAILURE_NOT_EVALUATED,
        )
        val errorFailures = setOf(
            ProbeFailure.PLATFORM_FAILURE,
            ProbeFailure.DISAPPEARED,
            ProbeFailure.READ_LIMIT,
            ProbeFailure.INVALID_METADATA,
        )
        ProbeFailure.entries.forEach { failure ->
            val window = window(
                plainSnapshot().copy(
                    defaultNetwork = NetworkObservation(ObservationState.UNAVAILABLE, failure = failure),
                ),
            )
            val row = window.networkCopyRows().first()
            assertEquals(tMsg(NetworkRiskCopyKey.STATE_UNAVAILABLE), row.value)
            assertEquals(
                tMsg(
                    NetworkRiskCopyKey.DETAIL_CALLER_DEFAULT_NETWORK,
                    tNested(tMsg(failureKeys.getValue(failure))),
                ),
                row.detail,
            )
            assertInfo(row.status, if (failure in errorFailures) InfoKind.ERROR else InfoKind.SUPPORT)
        }
    }
}
