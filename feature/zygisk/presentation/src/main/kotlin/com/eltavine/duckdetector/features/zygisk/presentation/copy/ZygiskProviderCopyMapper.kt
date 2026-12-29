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

package com.eltavine.duckdetector.features.zygisk.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.zygisk.domain.ProviderRuleState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskProviderObservation

internal class ZygiskProviderCopyMapper {
    fun summary(configuration: ZygiskProviderObservation): UiText = when {
        !configuration.requested -> text(ZygiskCopyKey.METHOD_SUMMARY_NOT_REQUESTED)
        configuration.hasEvidence && configuration.limited -> text(
            ZygiskCopyKey.PROVIDER_SUMMARY_LIMITED,
            nested(indicators(configuration)),
        )
        configuration.hasEvidence -> indicators(configuration)
        configuration.limited -> text(ZygiskCopyKey.METHOD_SUMMARY_LIMITED_COVERAGE)
        else -> text(ZygiskCopyKey.METHOD_SUMMARY_NO_MATCH)
    }

    fun detailLines(configuration: ZygiskProviderObservation): List<UiText> = buildList {
        val bridge = configuration.bridgePrefix?.let { nested(flagText(it)) }
            ?: nested(text(ZygiskCopyKey.VALUE_UNKNOWN))
        add(text(ZygiskCopyKey.PROVIDER_DETAIL_BRIDGE, bridge))
        add(text(ZygiskCopyKey.PROVIDER_DETAIL_LOCK, nested(ruleValueText(configuration.unshareLock))))
        add(text(ZygiskCopyKey.PROVIDER_DETAIL_SOCKET, nested(ruleValueText(configuration.zygiskSocket))))
        val failure = configuration.policyFailure
        if (failure != null) {
            add(policyFailureText(failure))
        } else {
            configuration.policyError?.let { add(literal(it)) }
        }
        add(text(ZygiskCopyKey.PROVIDER_DETAIL_TAIL))
    }

    private fun indicators(configuration: ZygiskProviderObservation): UiText {
        val parts = buildList {
            if (configuration.bridgePrefix == true) add(text(ZygiskCopyKey.PROVIDER_INDICATOR_BRIDGE))
            if (configuration.unshareLock == ProviderRuleState.ALLOWED) {
                add(text(ZygiskCopyKey.PROVIDER_INDICATOR_LOCK))
            }
            if (configuration.zygiskSocket == ProviderRuleState.ALLOWED) {
                add(text(ZygiskCopyKey.PROVIDER_INDICATOR_SOCKET))
            }
        }
        return when (parts.size) {
            1 -> parts[0]
            2 -> joinTwo(parts[0], parts[1])
            3 -> joinThree(parts[0], parts[1], parts[2])
            else -> text(ZygiskCopyKey.METHOD_SUMMARY_NO_MATCH)
        }
    }
}
