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

package com.eltavine.duckdetector.features.bootloader.presentation

import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderEvidenceMode
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFinding
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFindingGroup
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFindingKind
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFindingSeverity
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderImpact
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderImpactKind
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderMethodKind
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderMethodOutcome
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderMethodResult
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderReport
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderStage
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderState
import com.eltavine.duckdetector.features.bootloader.presentation.copy.BootloaderCopyKey
import com.eltavine.duckdetector.features.bootloader.presentation.model.BootloaderHeaderFact
import org.junit.Assert.assertEquals
import org.junit.Test

/** Shared report fixtures for the split Bootloader copy mapper tests. */

internal fun report(
    state: BootloaderState = BootloaderState.VERIFIED,
    evidenceMode: BootloaderEvidenceMode = BootloaderEvidenceMode.ATTESTATION,
    trustRoot: TeeTrustRoot = TeeTrustRoot.GOOGLE,
    tier: TeeTier = TeeTier.TEE,
    findings: List<BootloaderFinding> = emptyList(),
    checkedPropertyCount: Int = 8,
    attestationChainLength: Int = 2,
    consistencyFindingCount: Int = 0,
    impacts: List<BootloaderImpact> = emptyList(),
    methods: List<BootloaderMethodResult> = emptyList(),
    hardwareBacked: Boolean = true,
    deviceLocked: Boolean? = null,
    certificateChainValid: Boolean = true,
    keyPairGenerationFailure: Boolean = false,
): BootloaderReport {
    return BootloaderReport(
        stage = BootloaderStage.READY,
        state = state,
        evidenceMode = evidenceMode,
        trustRoot = trustRoot,
        tier = tier,
        attestationAvailable = attestationChainLength > 0,
        hardwareBacked = hardwareBacked,
        attestationChainLength = attestationChainLength,
        checkedPropertyCount = checkedPropertyCount,
        observedPropertyCount = checkedPropertyCount,
        nativePropertyHitCount = 0,
        rawBootParamHitCount = 0,
        sourceMismatchCount = 0,
        consistencyFindingCount = consistencyFindingCount,
        findings = findings,
        impacts = impacts,
        methods = methods,
        deviceLocked = deviceLocked,
        certificateChainValid = certificateChainValid,
        keyPairGenerationFailure = keyPairGenerationFailure,
    )
}

internal fun finding(
    id: String,
    severity: BootloaderFindingSeverity,
    group: BootloaderFindingGroup = BootloaderFindingGroup.CONSISTENCY,
    detail: String? = null,
): BootloaderFinding {
    return BootloaderFinding(
        id = id,
        label = "Evidence",
        value = "Observed",
        group = group,
        severity = severity,
        detail = detail,
        kind = BootloaderFindingKind.fromId(id),
    )
}

internal fun method(
    kind: BootloaderMethodKind,
    outcome: BootloaderMethodOutcome,
    detail: String? = null,
    count: Int? = null,
    total: Int? = null,
): BootloaderMethodResult {
    return BootloaderMethodResult(
        label = "Method",
        summary = "Summary",
        outcome = outcome,
        detail = detail,
        kind = kind,
        count = count,
        total = total,
    )
}

internal fun expectedFactLabel(fact: BootloaderHeaderFact): CopyKey {
    return when (fact) {
        BootloaderHeaderFact.STATE -> BootloaderCopyKey.FACT_STATE
        BootloaderHeaderFact.PROOF -> BootloaderCopyKey.FACT_PROOF
        BootloaderHeaderFact.TIER -> BootloaderCopyKey.FACT_TIER
        BootloaderHeaderFact.TRUST -> BootloaderCopyKey.FACT_TRUST
    }
}

internal fun collectKeys(text: UiText, into: MutableSet<CopyKey>) {
    when (text) {
        is UiText.Literal -> Unit
        is UiText.Message -> {
            into += text.key
            text.args.forEach { arg -> collectArgKeys(arg, into) }
        }

        is UiText.Plural -> {
            into += text.key
            text.args.forEach { arg -> collectArgKeys(arg, into) }
        }
    }
}

internal fun collectArgKeys(arg: TextArg, into: MutableSet<CopyKey>) {
    when (arg) {
        is TextArg.Literal -> Unit
        is TextArg.Count -> Unit
        is TextArg.Nested -> collectKeys(arg.text, into)
    }
}
