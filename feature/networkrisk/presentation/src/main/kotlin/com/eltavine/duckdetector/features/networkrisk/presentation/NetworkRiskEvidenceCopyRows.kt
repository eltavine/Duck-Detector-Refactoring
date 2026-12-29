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
import com.eltavine.duckdetector.features.networkrisk.domain.NetworkRiskReport
import com.eltavine.duckdetector.features.networkrisk.domain.ObservationState
import com.eltavine.duckdetector.features.networkrisk.domain.ProbeFailure
import com.eltavine.duckdetector.features.networkrisk.domain.SampleConsistency
import com.eltavine.duckdetector.features.networkrisk.presentation.copy.NetworkRiskCopyKey
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskDetailRowCopy

internal fun NetworkRiskReport.clientCopyRows(): List<NetworkRiskDetailRowCopy> = buildList {
    val inventory = clients ?: return@buildList
    val visibility = raw(inventory.visibility.name)
    add(
        copyRow(
            label = message(NetworkRiskCopyKey.ROW_PACKAGE_VISIBILITY),
            state = inventory.state,
            detail = message(NetworkRiskCopyKey.DETAIL_PACKAGE_VISIBILITY, nested(visibility)),
            value = visibility,
            failure = if (inventory.state == ObservationState.UNAVAILABLE) {
                ProbeFailure.PLATFORM_FAILURE
            } else {
                null
            },
        ),
    )
    inventory.clients.forEach { client ->
        val version = client.version?.let(::raw) ?: message(NetworkRiskCopyKey.VALUE_UNKNOWN_LOWER)
        add(
            copyRow(
                label = raw(client.displayName),
                state = client.state,
                detail = message(
                    NetworkRiskCopyKey.DETAIL_CLIENT,
                    nested(raw(client.packageName)),
                    nested(client.identity.copyText()),
                    nested(client.signingState.copyLabel()),
                    nested(client.signingFailure.copyFailure()),
                    nested(version),
                ),
                failure = client.signingFailure,
                warning = true,
            ),
        )
    }
}

internal fun NetworkRiskReport.moduleCopyRows(): List<NetworkRiskDetailRowCopy> = buildList {
    modules.forEach { module ->
        val name = module.deployment.copyName()
        val metadata = module.metadata
        val version = metadata.value?.let(::raw) ?: message(NetworkRiskCopyKey.VALUE_UNKNOWN_LOWER)
        add(
            copyRow(
                label = message(NetworkRiskCopyKey.ROW_MODULE_DEPLOYMENT_TRACE, nested(name)),
                state = metadata.state,
                detail = message(
                    NetworkRiskCopyKey.DETAIL_MODULE_DEPLOYMENT,
                    nested(version),
                    nested(metadata.failure.copyFailure()),
                ),
                failure = metadata.failure,
                warning = true,
            ),
        )
        add(
            copyRow(
                label = message(NetworkRiskCopyKey.ROW_MODULE_SERVICE_RESPONSE, nested(name)),
                state = ObservationState.UNAVAILABLE,
                detail = message(NetworkRiskCopyKey.DETAIL_MODULE_SERVICE),
            ),
        )
        add(
            copyRow(
                label = message(NetworkRiskCopyKey.ROW_MODULE_TRAFFIC_EFFECT, nested(name)),
                state = ObservationState.UNAVAILABLE,
                detail = message(NetworkRiskCopyKey.DETAIL_MODULE_TRAFFIC),
            ),
        )
    }
}

internal fun NetworkRiskReport.scanCopyRows(): List<NetworkRiskDetailRowCopy> = buildList {
    network?.let { window ->
        val repeated = window.consistency == SampleConsistency.REPEATED
        add(
            copyRow(
                label = message(NetworkRiskCopyKey.ROW_SAMPLE_CONSISTENCY),
                state = if (repeated) ObservationState.OBSERVED else ObservationState.INCONCLUSIVE,
                detail = UiText.Plural(
                    key = NetworkRiskCopyKey.SAMPLE_CONSISTENCY_DETAIL,
                    count = window.attempts.toLong(),
                    args = listOf(
                        countArg(window.attempts),
                        countArg(window.durationMs),
                        nested(raw(window.startedAtEpochMs.toString())),
                    ),
                ),
                value = message(
                    if (repeated) NetworkRiskCopyKey.VALUE_REPEATED_SAMPLE
                    else NetworkRiskCopyKey.STATE_INCONCLUSIVE,
                ),
            ),
        )
    }
    add(
        copyRow(
            label = message(NetworkRiskCopyKey.ROW_ACTIVE_TESTS),
            state = ObservationState.UNAVAILABLE,
            detail = message(NetworkRiskCopyKey.DETAIL_ACTIVE_TESTS),
        ),
    )
    add(
        copyRow(
            label = message(NetworkRiskCopyKey.ROW_ROUTING_COVERAGE),
            state = ObservationState.UNSUPPORTED,
            detail = message(NetworkRiskCopyKey.DETAIL_ROUTING_COVERAGE),
        ),
    )
    add(
        copyRow(
            label = message(NetworkRiskCopyKey.ROW_EXPORT_PRIVACY),
            state = ObservationState.OBSERVED,
            detail = message(NetworkRiskCopyKey.DETAIL_EXPORT_PRIVACY),
        ),
    )
}
