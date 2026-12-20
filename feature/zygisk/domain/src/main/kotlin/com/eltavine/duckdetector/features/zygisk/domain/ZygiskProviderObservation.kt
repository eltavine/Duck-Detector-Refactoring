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

package com.eltavine.duckdetector.features.zygisk.domain

enum class ProviderRuleState {
    ALLOWED, DENIED, INVALID_CONTEXT, CONFLICT, UNAVAILABLE,
}

data class ZygiskProviderObservation(
    val requested: Boolean = false,
    val bridgePrefix: Boolean? = null,
    val unshareLock: ProviderRuleState = ProviderRuleState.UNAVAILABLE,
    val zygiskSocket: ProviderRuleState = ProviderRuleState.UNAVAILABLE,
    val policyError: String? = null,
) {
    val hasEvidence: Boolean
        get() = requested && (bridgePrefix == true || unshareLock == ProviderRuleState.ALLOWED ||
            zygiskSocket == ProviderRuleState.ALLOWED)

    val limited: Boolean
        get() = requested && (bridgePrefix == null || policyError != null ||
            listOf(unshareLock, zygiskSocket).any { it == ProviderRuleState.CONFLICT || it == ProviderRuleState.UNAVAILABLE })
}

enum class ProviderFamily(val label: String) {
    MAGISK("Magisk built-in"),
    NEXT("Zygisk Next"),
    RE("ReZygisk"),
    NEO("NeoZygisk"),
}

// Policy is only a label for an observed startup response. A shared socket
// rule cannot distinguish ReZygisk from NeoZygisk without the live comparison.
fun ZygiskStartupIo.candidate(configuration: ZygiskProviderObservation): ProviderFamily? {
    if (!hasEvidence || !configuration.requested || configuration.limited) return null
    val bridge = configuration.bridgePrefix == true
    val lock = configuration.unshareLock == ProviderRuleState.ALLOWED
    val socket = configuration.zygiskSocket == ProviderRuleState.ALLOWED
    if (listOf(bridge, lock, socket).count { it } != 1) return null
    return when (state) {
        StartupIoState.NAME_RESPONSE -> when {
            bridge -> ProviderFamily.MAGISK
            lock -> ProviderFamily.NEXT
            else -> ProviderFamily.RE
        }
        StartupIoState.SHORT_WRITES -> if (socket) ProviderFamily.NEO else null
        else -> null
    }
}
