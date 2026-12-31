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

package com.eltavine.duckdetector.capability.selinuxpolicy.data

import com.eltavine.duckdetector.core.native.NativePayloadContract
import com.eltavine.duckdetector.core.native.NativePayloadContractViolation

/**
 * Payload handling shared by the two probes that read a reply produced inside the dedicated
 * app_zygote carrier ([SelinuxStatusPageProbe] and [SelinuxStatusAbiProbe]).
 *
 * An empty reply is not a malformed payload. [NativePayloadContract]'s own note says a blank payload
 * never reaches [NativePayloadContract.requireKeys] because every parser answers it with a default
 * first; these two parsers called it straight away, so an empty carrier reply surfaced as
 * "NativePayloadContractViolation: missing required key OUTCOME" and hid the reason. A non-blank
 * reply that still lacks OUTCOME keeps the violation, and now names the payload's length and first
 * key so a re-wrapped carrier payload can be told apart from a native layer that dropped the key.
 */
internal object SelinuxPayloadEvidence {

    /** Reported instead of a contract violation when the carrier answered with nothing to parse. */
    const val NO_PAYLOAD_REASON: String =
        "The dedicated carrier returned no payload, so this probe had nothing to parse."

    fun hasNoPayload(payload: String): Boolean = payload.isBlank()

    /** Requires the outcome every native bridge writes, naming the payload when it is absent. */
    fun requireOutcome(payload: String) {
        try {
            NativePayloadContract.requireKeys(payload, "OUTCOME")
        } catch (violation: NativePayloadContractViolation) {
            throw NativePayloadContractViolation("${violation.message} (${describe(payload)})")
        }
    }

    private fun describe(payload: String): String {
        val firstKey = payload.lineSequence()
            .map { line -> line.trim() }
            .firstOrNull { line -> line.indexOf('=') > 0 }
            ?.substringBefore('=')
        return "payload length=${payload.length}, first key=${firstKey ?: "none"}"
    }
}
