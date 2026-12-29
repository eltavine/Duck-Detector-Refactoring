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

enum class ProviderContext {
    NOT_REQUESTED, INCOMPLETE, CONFLICT, MULTIPLE, NONE, BRIDGE, LOCK, SOCKET,
}

/** Fixed policy-collection explanations owned by the Zygisk provider probe. */
enum class ProviderPolicyFailure {
    COLLECTION_FAILED,
    UNVERIFIED_APP_ZYGOTE,
    ENFORCEMENT_NOT_VERIFIED,
    POLICY_CONTROLS_FAILED,
    RAW_CHECKS_INCOMPLETE,
    INCONSISTENT_GENERATION,
}

data class ZygiskProviderObservation(
    val requested: Boolean = false,
    val bridgePrefix: Boolean? = null,
    val unshareLock: ProviderRuleState = ProviderRuleState.UNAVAILABLE,
    val zygiskSocket: ProviderRuleState = ProviderRuleState.UNAVAILABLE,
    val policyError: String? = null,
    val policyFailure: ProviderPolicyFailure? = null,
) {
    val hasEvidence: Boolean
        get() = requested && (bridgePrefix == true || unshareLock == ProviderRuleState.ALLOWED ||
            zygiskSocket == ProviderRuleState.ALLOWED)

    val context: ProviderContext
        get() {
            if (!requested) return ProviderContext.NOT_REQUESTED
            val rules = listOf(unshareLock, zygiskSocket)
            if (ProviderRuleState.CONFLICT in rules) return ProviderContext.CONFLICT
            if (bridgePrefix == null || policyError != null || ProviderRuleState.UNAVAILABLE in rules) {
                return ProviderContext.INCOMPLETE
            }
            val matches = buildList {
                if (bridgePrefix) add(ProviderContext.BRIDGE)
                if (unshareLock == ProviderRuleState.ALLOWED) add(ProviderContext.LOCK)
                if (zygiskSocket == ProviderRuleState.ALLOWED) add(ProviderContext.SOCKET)
            }
            return when (matches.size) {
                0 -> ProviderContext.NONE
                1 -> matches.single()
                else -> ProviderContext.MULTIPLE
            }
        }

    val limited: Boolean
        get() = when (context) {
            ProviderContext.CONFLICT, ProviderContext.INCOMPLETE, ProviderContext.MULTIPLE -> true
            else -> false
        }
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
    return when (configuration.context) {
        ProviderContext.BRIDGE -> ProviderFamily.MAGISK.takeIf { state == StartupIoState.NAME_RESPONSE }
        ProviderContext.LOCK -> ProviderFamily.NEXT.takeIf { state == StartupIoState.NAME_RESPONSE }
        ProviderContext.SOCKET -> when (state) {
            StartupIoState.NAME_RESPONSE -> ProviderFamily.RE
            StartupIoState.SHORT_WRITES -> ProviderFamily.NEO
            else -> null
        }
        else -> null
    }
}
