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
import org.junit.Test

class NetworkRiskProxyCopyRowsTest {

    @Test
    fun `proxy rows map static pac jvm cross-check dns and raw evidence`() {
        val rows = richReport().network!!.proxyCopyRows()
        assertEquals(9, rows.size)

        val static8080 = tPlural(NetworkRiskCopyKey.EXCLUSION_COUNT, 2, TextArg.Count(2))
        assertEquals(tMsg(NetworkRiskCopyKey.ROW_DEFAULT_HTTP_PROXY), rows[0].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_OBSERVED), rows[0].value)
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.DETAIL_DEFAULT_HTTP_PROXY,
                tNested(tMsg(NetworkRiskCopyKey.PROXY_STATIC, tRaw("8080"), tNested(static8080))),
            ),
            rows[0].detail,
        )
        assertWarning(rows[0].status)

        assertEquals(tMsg(NetworkRiskCopyKey.ROW_JVM_HTTP_PROXY), rows[1].label)
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.JVM_PROXY_VALUE,
                tNested(tMsg(NetworkRiskCopyKey.STATE_OBSERVED)),
                tNested(rawUi("7890")),
            ),
            rows[1].value,
        )
        assertEquals(tMsg(NetworkRiskCopyKey.DETAIL_JVM_HTTP_PROXY, tNested(rawUi(""))), rows[1].detail)
        assertWarning(rows[1].status)

        assertEquals(tMsg(NetworkRiskCopyKey.ROW_PROXY_SOURCE_CROSS_CHECK), rows[2].label)
        assertEquals(tMsg(NetworkRiskCopyKey.VALUE_VIEWS_DIFFER), rows[2].value)
        assertEquals(tMsg(NetworkRiskCopyKey.DETAIL_PROXY_SOURCE_CROSS_CHECK), rows[2].detail)
        assertInfo(rows[2].status, InfoKind.SUPPORT)

        assertEquals(tMsg(NetworkRiskCopyKey.ROW_NETWORK_LINK_PROXY, tNested(rawUi("1"))), rows[3].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_OBSERVED), rows[3].value)
        assertEquals(
            tMsg(
                NetworkRiskCopyKey.PROXY_STATIC,
                tRaw("7890"),
                tNested(tPlural(NetworkRiskCopyKey.EXCLUSION_COUNT, 1, TextArg.Count(1))),
            ),
            rows[3].detail,
        )
        assertWarning(rows[3].status)

        assertEquals(tMsg(NetworkRiskCopyKey.ROW_NETWORK_PRIVATE_DNS, tNested(rawUi("1"))), rows[4].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_OBSERVED), rows[4].value)
        assertEquals(
            tMsg(NetworkRiskCopyKey.DETAIL_PRIVATE_DNS, tNested(rawUi("true")), TextArg.Count(2)),
            rows[4].detail,
        )
        assertInfo(rows[4].status, InfoKind.SUPPORT)

        assertEquals(tMsg(NetworkRiskCopyKey.ROW_NETWORK_LINK_PROXY, tNested(rawUi("2"))), rows[5].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_NOT_OBSERVED), rows[5].value)
        assertEquals(
            tMsg(NetworkRiskCopyKey.DETAIL_NETWORK_LINK_PROXY, tNested(rawUi(""))),
            rows[5].detail,
        )
        assertInfo(rows[5].status, InfoKind.SUPPORT)

        assertEquals(tMsg(NetworkRiskCopyKey.ROW_NETWORK_PRIVATE_DNS, tNested(rawUi("2"))), rows[6].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_NOT_OBSERVED), rows[6].value)
        assertEquals(rawUi(""), rows[6].detail)
        assertInfo(rows[6].status, InfoKind.SUPPORT)

        assertEquals(tMsg(NetworkRiskCopyKey.ROW_NETWORK_LINK_PROXY, tNested(rawUi("3"))), rows[7].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_NOT_OBSERVED), rows[7].value)
        assertEquals(
            tMsg(NetworkRiskCopyKey.DETAIL_NETWORK_LINK_PROXY, tNested(rawUi(""))),
            rows[7].detail,
        )
        assertInfo(rows[7].status, InfoKind.SUPPORT)

        assertEquals(tMsg(NetworkRiskCopyKey.ROW_NETWORK_PRIVATE_DNS, tNested(rawUi("3"))), rows[8].label)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_NOT_OBSERVED), rows[8].value)
        assertEquals(
            tMsg(NetworkRiskCopyKey.DETAIL_PRIVATE_DNS, tNested(rawUi("false")), TextArg.Count(0)),
            rows[8].detail,
        )
        assertInfo(rows[8].status, InfoKind.SUPPORT)
    }

    @Test
    fun `proxy comparison variants and unavailable sources map to typed values`() {
        val expected = mapOf(
            ProxySourceComparison.ALIGNED to NetworkRiskCopyKey.VALUE_ALIGNED,
            ProxySourceComparison.DIFFERENT to NetworkRiskCopyKey.VALUE_VIEWS_DIFFER,
            ProxySourceComparison.PAC_NOT_COMPARABLE to NetworkRiskCopyKey.VALUE_NOT_COMPARABLE_PAC,
            ProxySourceComparison.SOURCE_UNAVAILABLE to NetworkRiskCopyKey.VALUE_NOT_COMPARABLE_SOURCE,
        )
        ProxySourceComparison.entries.forEach { comparison ->
            val snapshot = plainSnapshot().copy(
                proxySources = ProxySourceCheck(NetworkObservation.observed(7890), comparison),
            )
            val rows = window(snapshot).proxyCopyRows()
            assertEquals(tMsg(expected.getValue(comparison)), rows[2].value)
            assertInfo(rows[2].status, InfoKind.SUPPORT)

            val changed = window(snapshot, SampleConsistency.CHANGED).proxyCopyRows()
            assertEquals(tMsg(NetworkRiskCopyKey.STATE_INCONCLUSIVE), changed[2].value)
            assertInfo(changed[2].status, InfoKind.SUPPORT)
        }

        val pac = plainWindow().copy(
            snapshot = plainSnapshot().copy(defaultProxy = NetworkObservation.observed(ProxyConfiguration(ProxyKind.PAC, 0, 0))),
        ).proxyCopyRows()
        assertEquals(
            tMsg(NetworkRiskCopyKey.DETAIL_DEFAULT_HTTP_PROXY, tNested(tMsg(NetworkRiskCopyKey.PROXY_PAC))),
            pac[0].detail,
        )
        assertWarning(pac[0].status)

        val failed = plainWindow().copy(
            snapshot = plainSnapshot().copy(
                defaultProxy = NetworkObservation(ObservationState.UNAVAILABLE, failure = ProbeFailure.READ_LIMIT),
                proxySources = ProxySourceCheck(
                    NetworkObservation(ObservationState.UNAVAILABLE, failure = ProbeFailure.ACCESS_DENIED),
                    ProxySourceComparison.SOURCE_UNAVAILABLE,
                ),
            ),
        ).proxyCopyRows()
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_UNAVAILABLE), failed[0].value)
        assertEquals(
            tMsg(NetworkRiskCopyKey.DETAIL_DEFAULT_HTTP_PROXY, tNested(tMsg(NetworkRiskCopyKey.FAILURE_READ_LIMIT))),
            failed[0].detail,
        )
        assertInfo(failed[0].status, InfoKind.ERROR)
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_UNAVAILABLE), failed[1].value)
        assertEquals(
            tMsg(NetworkRiskCopyKey.DETAIL_JVM_HTTP_PROXY, tNested(tMsg(NetworkRiskCopyKey.FAILURE_ACCESS_DENIED))),
            failed[1].detail,
        )
        assertInfo(failed[1].status, InfoKind.SUPPORT)

        val pacLink = plainWindow().copy(
            snapshot = plainSnapshot().copy(
                visibleNetworks = NetworkObservation.observed(
                    listOf(
                        VisibleNetwork(
                            DEFAULT_HANDLE,
                            NetworkObservation.observed(setOf(NetworkTransport.WIFI)),
                            NetworkObservation.observed(link(proxy = ProxyConfiguration(ProxyKind.PAC, 0, 0))),
                        ),
                    ),
                ),
            ),
        ).proxyCopyRows()
        assertEquals(tMsg(NetworkRiskCopyKey.STATE_OBSERVED), pacLink[3].value)
        assertEquals(tMsg(NetworkRiskCopyKey.PROXY_PAC), pacLink[3].detail)
        assertWarning(pacLink[3].status)
    }
}
