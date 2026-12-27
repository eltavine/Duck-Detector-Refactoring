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
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.networkrisk.domain.AddressFamily
import com.eltavine.duckdetector.features.networkrisk.domain.ClientIdentity
import com.eltavine.duckdetector.features.networkrisk.domain.LinkContext
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkClientEvidence
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkClientInventory
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkObservation
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkRiskReport
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkRiskStage
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkSampleWindow
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkSnapshot
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkTransport
import com.eltavine.duckdetector.features.networkrisk.domain.ObservationState
import com.eltavine.duckdetector.features.networkrisk.domain.ProbeFailure
import com.eltavine.duckdetector.features.networkrisk.domain.ProxyConfiguration
import com.eltavine.duckdetector.features.networkrisk.domain.ProxyDeployment
import com.eltavine.duckdetector.features.networkrisk.domain.ProxyKind
import com.eltavine.duckdetector.features.networkrisk.domain.ProxyModuleEvidence
import com.eltavine.duckdetector.features.networkrisk.domain.ProxySourceCheck
import com.eltavine.duckdetector.features.networkrisk.domain.ProxySourceComparison
import com.eltavine.duckdetector.features.networkrisk.domain.SampleConsistency
import com.eltavine.duckdetector.features.networkrisk.domain.VisibleNetwork
import com.eltavine.duckdetector.features.networkrisk.domain.VisibleRoute

internal const val DEFAULT_HANDLE = 100L
internal const val BOUND_HANDLE = 200L

internal fun routes(vararg families: AddressFamily): List<VisibleRoute> = families.mapIndexed { index, family ->
    VisibleRoute(family, 0, defaultRoute = index == 0, hasGateway = index % 2 == 0)
}

internal fun link(
    interfaceName: String? = "wlan0",
    routes: List<VisibleRoute> = routes(AddressFamily.IPV4),
    proxy: ProxyConfiguration? = null,
    privateDnsActive: Boolean = false,
    strictPrivateDns: Boolean = false,
    dnsServerCount: Int = 0,
): LinkContext = LinkContext(interfaceName, routes, proxy, privateDnsActive, strictPrivateDns, dnsServerCount)

internal fun visibleNetwork(
    handle: Long,
    transports: NetworkObservation<Set<NetworkTransport>> = NetworkObservation.observed(setOf(NetworkTransport.WIFI)),
    link: NetworkObservation<LinkContext> = NetworkObservation.observed(link()),
): VisibleNetwork = VisibleNetwork(handle, transports, link)

internal fun window(
    snapshot: NetworkSnapshot,
    consistency: SampleConsistency = SampleConsistency.REPEATED,
    startedAtEpochMs: Long = 1_000L,
    durationMs: Long = 120L,
    attempts: Int = 2,
): NetworkSampleWindow = NetworkSampleWindow(snapshot, consistency, startedAtEpochMs, durationMs, attempts)

internal fun plainSnapshot(): NetworkSnapshot = NetworkSnapshot(
    defaultNetwork = NetworkObservation.observed(DEFAULT_HANDLE),
    boundNetwork = NetworkObservation.absent(),
    defaultProxy = NetworkObservation.absent(),
    visibleNetworks = NetworkObservation.observed(listOf(visibleNetwork(DEFAULT_HANDLE))),
    proxySources = ProxySourceCheck(NetworkObservation.absent(), ProxySourceComparison.ALIGNED),
)

internal fun plainWindow(): NetworkSampleWindow = window(plainSnapshot())

internal fun plainReport(): NetworkRiskReport = NetworkRiskReport(
    stage = NetworkRiskStage.READY,
    network = plainWindow(),
    clients = NetworkClientInventory(InstalledPackageVisibility.RESTRICTED, ObservationState.OBSERVED, emptyList()),
    modules = emptyList(),
)

/**
 * A synthetic READY report rich enough to reach warning, incomplete, plural and raw-evidence paths.
 * It is intentionally not a claim that these observations can occur together on a device.
 */
internal fun richReport(
    consistency: SampleConsistency = SampleConsistency.REPEATED,
    comparison: ProxySourceComparison = ProxySourceComparison.DIFFERENT,
    defaultHandle: Long = DEFAULT_HANDLE,
    boundHandle: Long = BOUND_HANDLE,
): NetworkRiskReport {
    val firstLink = link(
        interfaceName = "tun0",
        routes = routes(AddressFamily.IPV4, AddressFamily.IPV6),
        proxy = ProxyConfiguration(ProxyKind.STATIC, 7890, 1),
        privateDnsActive = true,
        strictPrivateDns = true,
        dnsServerCount = 2,
    )
    val networks = listOf(
        visibleNetwork(
            defaultHandle,
            NetworkObservation.observed(setOf(NetworkTransport.WIFI, NetworkTransport.VPN)),
            NetworkObservation.observed(firstLink),
        ),
        visibleNetwork(
            boundHandle,
            NetworkObservation(ObservationState.UNAVAILABLE, failure = ProbeFailure.DISAPPEARED),
            NetworkObservation.absent(),
        ),
        visibleNetwork(
            303L,
            NetworkObservation.observed(setOf(NetworkTransport.CELLULAR)),
            NetworkObservation.observed(link(interfaceName = null, privateDnsActive = false)),
        ),
    )
    val snapshot = NetworkSnapshot(
        defaultNetwork = NetworkObservation.observed(defaultHandle),
        boundNetwork = NetworkObservation.observed(boundHandle),
        defaultProxy = NetworkObservation.observed(ProxyConfiguration(ProxyKind.STATIC, 8080, 2)),
        visibleNetworks = NetworkObservation.observed(networks),
        proxySources = ProxySourceCheck(NetworkObservation.observed(7890), comparison),
    )
    return NetworkRiskReport(
        stage = NetworkRiskStage.READY,
        network = window(snapshot, consistency, startedAtEpochMs = 1_234_567L, durationMs = 500L, attempts = 3),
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
        modules = listOf(
            ProxyModuleEvidence(ProxyDeployment.BOX4MAGISK, NetworkObservation.observed("v5.0.1")),
            ProxyModuleEvidence(
                ProxyDeployment.BOX_FOR_ROOT,
                NetworkObservation(ObservationState.UNAVAILABLE, failure = ProbeFailure.INVALID_METADATA),
            ),
        ),
    )
}

internal fun UiText.keys(): Set<com.eltavine.duckdetector.core.copy.CopyKey> = when (this) {
    is UiText.Literal -> emptySet()
    is UiText.Message -> setOf(key) + args.flatMap { it.keys() }
    is UiText.Plural -> setOf(key) + args.flatMap { it.keys() }
}

private fun com.eltavine.duckdetector.core.copy.TextArg.keys(): Set<com.eltavine.duckdetector.core.copy.CopyKey> = when (this) {
    is com.eltavine.duckdetector.core.copy.TextArg.Literal -> emptySet()
    is com.eltavine.duckdetector.core.copy.TextArg.Count -> emptySet()
    is com.eltavine.duckdetector.core.copy.TextArg.Nested -> text.keys()
}
