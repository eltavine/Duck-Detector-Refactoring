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

package com.eltavine.duckdetector.features.networkrisk.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkSampleWindow
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkTransport
import com.eltavine.duckdetector.features.networkrisk.domain.ObservationState
import com.eltavine.duckdetector.features.networkrisk.domain.ProxySourceComparison
import com.eltavine.duckdetector.features.networkrisk.domain.SampleConsistency
import com.eltavine.duckdetector.features.networkrisk.domain.stateFor
import com.eltavine.duckdetector.features.networkrisk.domain.toObservationState
import com.eltavine.duckdetector.features.networkrisk.presentation.copy.NetworkRiskCopyKey
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskDetailRowCopy

internal fun NetworkSampleWindow.networkCopyRows(): List<NetworkRiskDetailRowCopy> = buildList {
    val data = snapshot

    val defaultState = stateFor(data.defaultNetwork.state)
    add(
        copyRow(
            label = message(NetworkRiskCopyKey.ROW_CALLER_DEFAULT_NETWORK),
            state = defaultState,
            detail = message(
                NetworkRiskCopyKey.DETAIL_CALLER_DEFAULT_NETWORK,
                nested(data.defaultNetwork.failure.copyFailure()),
            ),
            value = data.defaultNetwork.value?.let { handle ->
                message(
                    NetworkRiskCopyKey.VALUE_WITH_LOCAL_HANDLE,
                    nested(defaultState.copyLabel()),
                    nested(raw(handle.toString())),
                )
            } ?: defaultState.copyLabel(),
            failure = data.defaultNetwork.failure,
        ),
    )

    val boundState = stateFor(data.boundNetwork.state)
    add(
        copyRow(
            label = message(NetworkRiskCopyKey.ROW_PROCESS_BINDING),
            state = boundState,
            detail = message(
                NetworkRiskCopyKey.DETAIL_PROCESS_BINDING,
                nested(data.boundNetwork.failure.copyFailure()),
            ),
            value = data.boundNetwork.value?.let { handle ->
                message(
                    NetworkRiskCopyKey.VALUE_WITH_LOCAL_HANDLE,
                    nested(boundState.copyLabel()),
                    nested(raw(handle.toString())),
                )
            } ?: boundState.copyLabel(),
            failure = data.boundNetwork.failure,
        ),
    )

    val visibleState = stateFor(data.visibleNetworks.state)
    val returned = data.visibleNetworks.value?.size ?: 0
    add(
        copyRow(
            label = message(NetworkRiskCopyKey.ROW_VISIBLE_NETWORKS),
            state = visibleState,
            detail = message(
                NetworkRiskCopyKey.DETAIL_VISIBLE_NETWORKS,
                nested(data.visibleNetworks.failure.copyFailure()),
            ),
            value = UiText.Plural(
                key = NetworkRiskCopyKey.VISIBLE_NETWORKS_VALUE,
                count = returned.toLong(),
                args = listOf(nested(visibleState.copyLabel()), countArg(returned)),
            ),
            failure = data.visibleNetworks.failure,
        ),
    )

    data.visibleNetworks.value.orEmpty().forEachIndexed { index, network ->
        val isDefault = network.handle == data.defaultNetwork.value
        val isBound = network.handle == data.boundNetwork.value
        val roles = message(
            when {
                isDefault && isBound -> NetworkRiskCopyKey.ROLES_CALLER_DEFAULT_PROCESS_BOUND
                isDefault -> NetworkRiskCopyKey.ROLE_CALLER_DEFAULT
                isBound -> NetworkRiskCopyKey.ROLE_PROCESS_BOUND
                else -> NetworkRiskCopyKey.ROLE_OTHER_VISIBLE
            },
        )
        val number = raw((index + 1).toString())

        val transportsState = stateFor(network.transports.state)
        val transportNames = network.transports.value
            ?.sortedBy { it.ordinal }
            ?.joinToString { it.name }
        val transportValue = transportNames?.let(::raw) ?: message(NetworkRiskCopyKey.VALUE_UNKNOWN_LOWER)
        add(
            copyRow(
                label = message(NetworkRiskCopyKey.ROW_NETWORK_TRANSPORTS, nested(number)),
                state = transportsState,
                detail = message(
                    NetworkRiskCopyKey.DETAIL_NETWORK_TRANSPORTS,
                    nested(roles),
                    nested(network.transports.failure.copyFailure()),
                ),
                value = message(
                    NetworkRiskCopyKey.TRANSPORTS_VALUE,
                    nested(transportsState.copyLabel()),
                    nested(transportValue),
                ),
                failure = network.transports.failure,
                warning = data.visibleNetworks.state == ObservationState.OBSERVED &&
                    NetworkTransport.VPN in network.transports.value.orEmpty(),
            ),
        )

        val link = network.link.value
        val linkState = stateFor(network.link.state)
        val linkValue = if (link == null) {
            linkState.copyLabel()
        } else {
            message(
                NetworkRiskCopyKey.INTERFACE_VALUE,
                nested(linkState.copyLabel()),
                link.interfaceName?.let { nested(raw(it)) }
                    ?: nested(message(NetworkRiskCopyKey.VALUE_UNNAMED_INTERFACE)),
                nested(link.routes.copyRouteSummary()),
            )
        }
        add(
            copyRow(
                label = message(NetworkRiskCopyKey.ROW_NETWORK_INTERFACE, nested(number)),
                state = linkState,
                detail = message(
                    NetworkRiskCopyKey.DETAIL_NETWORK_INTERFACE,
                    nested(roles),
                    nested(network.link.failure.copyFailure()),
                ),
                value = linkValue,
                failure = network.link.failure,
            ),
        )
    }
}

internal fun NetworkSampleWindow.proxyCopyRows(): List<NetworkRiskDetailRowCopy> = buildList {
    val defaultProxy = snapshot.defaultProxy
    val defaultProxyState = stateFor(defaultProxy.state)
    val defaultProxyPayload = defaultProxy.value?.copyDescription()
        ?: defaultProxy.failure.copyFailure()
    add(
        copyRow(
            label = message(NetworkRiskCopyKey.ROW_DEFAULT_HTTP_PROXY),
            state = defaultProxyState,
            detail = message(
                NetworkRiskCopyKey.DETAIL_DEFAULT_HTTP_PROXY,
                nested(defaultProxyPayload),
            ),
            failure = defaultProxy.failure,
            warning = true,
        ),
    )

    snapshot.proxySources?.let { sources ->
        val jvm = sources.jvmHttpProxy
        val jvmState = stateFor(jvm.state)
        val jvmValue = jvm.value?.let { port ->
            message(
                NetworkRiskCopyKey.JVM_PROXY_VALUE,
                nested(jvmState.copyLabel()),
                nested(raw(port.toString())),
            )
        } ?: jvmState.copyLabel()
        add(
            copyRow(
                label = message(NetworkRiskCopyKey.ROW_JVM_HTTP_PROXY),
                state = jvmState,
                detail = message(
                    NetworkRiskCopyKey.DETAIL_JVM_HTTP_PROXY,
                    nested(jvm.failure.copyFailure()),
                ),
                value = jvmValue,
                failure = jvm.failure,
                warning = true,
            ),
        )

        val comparisonState = stateFor(sources.comparison.toObservationState())
        val comparisonValue = if (consistency == SampleConsistency.CHANGED) {
            message(NetworkRiskCopyKey.STATE_INCONCLUSIVE)
        } else {
            when (sources.comparison) {
                ProxySourceComparison.ALIGNED -> message(NetworkRiskCopyKey.VALUE_ALIGNED)
                ProxySourceComparison.DIFFERENT -> message(NetworkRiskCopyKey.VALUE_VIEWS_DIFFER)
                ProxySourceComparison.PAC_NOT_COMPARABLE ->
                    message(NetworkRiskCopyKey.VALUE_NOT_COMPARABLE_PAC)
                ProxySourceComparison.SOURCE_UNAVAILABLE ->
                    message(NetworkRiskCopyKey.VALUE_NOT_COMPARABLE_SOURCE)
            }
        }
        add(
            copyRow(
                label = message(NetworkRiskCopyKey.ROW_PROXY_SOURCE_CROSS_CHECK),
                state = comparisonState,
                detail = message(NetworkRiskCopyKey.DETAIL_PROXY_SOURCE_CROSS_CHECK),
                value = comparisonValue,
            ),
        )
    }

    snapshot.visibleNetworks.value.orEmpty().forEachIndexed { index, network ->
        val link = network.link.value
        val proxyState = when {
            link == null -> network.link.state
            link.proxy == null -> ObservationState.NOT_OBSERVED
            else -> ObservationState.OBSERVED
        }
        val number = raw((index + 1).toString())
        val proxyDetail = link?.proxy?.copyDescription() ?: message(
            NetworkRiskCopyKey.DETAIL_NETWORK_LINK_PROXY,
            nested(network.link.failure.copyFailure()),
        )
        add(
            copyRow(
                label = message(NetworkRiskCopyKey.ROW_NETWORK_LINK_PROXY, nested(number)),
                state = stateFor(proxyState),
                detail = proxyDetail,
                failure = network.link.failure,
                warning = snapshot.visibleNetworks.state == ObservationState.OBSERVED &&
                    network.link.state == ObservationState.OBSERVED,
            ),
        )

        val dnsState = when {
            link == null -> network.link.state
            link.privateDnsActive -> ObservationState.OBSERVED
            else -> ObservationState.NOT_OBSERVED
        }
        val dnsDetail = if (link == null) {
            network.link.failure.copyFailure()
        } else {
            message(
                NetworkRiskCopyKey.DETAIL_PRIVATE_DNS,
                nested(raw(link.strictPrivateDns.toString())),
                countArg(link.dnsServerCount),
            )
        }
        add(
            copyRow(
                label = message(NetworkRiskCopyKey.ROW_NETWORK_PRIVATE_DNS, nested(number)),
                state = stateFor(dnsState),
                detail = dnsDetail,
                failure = network.link.failure,
            ),
        )
    }
}
