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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.networkrisk.domain.AddressFamily
import com.eltavine.duckdetector.features.networkrisk.domain.ClientIdentity
import com.eltavine.duckdetector.features.networkrisk.domain.ObservationState
import com.eltavine.duckdetector.features.networkrisk.domain.ProbeFailure
import com.eltavine.duckdetector.features.networkrisk.domain.ProxyConfiguration
import com.eltavine.duckdetector.features.networkrisk.domain.ProxyDeployment
import com.eltavine.duckdetector.features.networkrisk.domain.ProxyKind
import com.eltavine.duckdetector.features.networkrisk.domain.VisibleRoute
import com.eltavine.duckdetector.features.networkrisk.presentation.copy.NetworkRiskCopyKey
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskDetailRowCopy

/** Typed value-to-copy helpers shared by the Network Risk copy mappers. */

internal fun message(key: NetworkRiskCopyKey, vararg args: TextArg): UiText =
    if (args.isEmpty()) UiText.Message(key) else UiText.Message(key, args.toList())

internal fun raw(value: String): UiText = UiText.Literal(value)

internal fun nested(text: UiText): TextArg = TextArg.Nested(text)

internal fun countArg(value: Long): TextArg = TextArg.Count(value)

internal fun countArg(value: Int): TextArg = countArg(value.toLong())

internal fun ObservationState.copyLabel(): UiText = message(
    when (this) {
        ObservationState.OBSERVED -> NetworkRiskCopyKey.STATE_OBSERVED
        ObservationState.NOT_OBSERVED -> NetworkRiskCopyKey.STATE_NOT_OBSERVED
        ObservationState.UNAVAILABLE -> NetworkRiskCopyKey.STATE_UNAVAILABLE
        ObservationState.PERMISSION_LIMITED -> NetworkRiskCopyKey.STATE_PERMISSION_LIMITED
        ObservationState.UNSUPPORTED -> NetworkRiskCopyKey.STATE_UNSUPPORTED
        ObservationState.INCONCLUSIVE -> NetworkRiskCopyKey.STATE_INCONCLUSIVE
    },
)

internal fun ProbeFailure?.copyFailure(): UiText = when (this) {
    ProbeFailure.ACCESS_DENIED -> message(NetworkRiskCopyKey.FAILURE_ACCESS_DENIED)
    ProbeFailure.PLATFORM_FAILURE -> message(NetworkRiskCopyKey.FAILURE_PLATFORM_FAILURE)
    ProbeFailure.DISAPPEARED -> message(NetworkRiskCopyKey.FAILURE_DISAPPEARED)
    ProbeFailure.READ_LIMIT -> message(NetworkRiskCopyKey.FAILURE_READ_LIMIT)
    ProbeFailure.INVALID_METADATA -> message(NetworkRiskCopyKey.FAILURE_INVALID_METADATA)
    ProbeFailure.NOT_EVALUATED -> message(NetworkRiskCopyKey.FAILURE_NOT_EVALUATED)
    null -> UiText.Literal("")
}

internal fun ProxyConfiguration.copyDescription(): UiText = when (kind) {
    ProxyKind.PAC -> message(NetworkRiskCopyKey.PROXY_PAC)
    ProxyKind.STATIC -> message(
        NetworkRiskCopyKey.PROXY_STATIC,
        TextArg.Literal(port.toString()),
        nested(
            UiText.Plural(
                key = NetworkRiskCopyKey.EXCLUSION_COUNT,
                count = exclusionCount.toLong(),
                args = listOf(countArg(exclusionCount)),
            ),
        ),
    )
}

internal fun List<VisibleRoute>.copyRouteSummary(): UiText = UiText.Plural(
    key = NetworkRiskCopyKey.ROUTE_SUMMARY,
    count = size.toLong(),
    args = listOf(
        countArg(size),
        countArg(count { it.family == AddressFamily.IPV4 }),
        countArg(count { it.family == AddressFamily.IPV6 }),
        countArg(count { it.defaultRoute }),
    ),
)

internal fun ClientIdentity.copyText(): UiText = message(
    when (this) {
        ClientIdentity.SIGNATURE_VERIFIED -> NetworkRiskCopyKey.IDENTITY_SIGNATURE_VERIFIED
        ClientIdentity.IDENTITY_UNVERIFIED -> NetworkRiskCopyKey.IDENTITY_UNVERIFIED
    },
)

internal fun ProxyDeployment.copyName(): UiText = message(
    when (this) {
        ProxyDeployment.BOX4MAGISK -> NetworkRiskCopyKey.MODULE_NAME_BOX4MAGISK
        ProxyDeployment.BOX_FOR_ROOT -> NetworkRiskCopyKey.MODULE_NAME_BOX_FOR_ROOT
    },
)

internal fun copyRow(
    label: UiText,
    state: ObservationState,
    detail: UiText,
    value: UiText = state.copyLabel(),
    failure: ProbeFailure? = null,
    warning: Boolean = false,
): NetworkRiskDetailRowCopy = NetworkRiskDetailRowCopy(
    label = label,
    value = value,
    status = observationStatus(state, failure, warning),
    detail = detail,
)
