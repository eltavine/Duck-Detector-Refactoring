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

package com.eltavine.duckdetector.features.bootloader.data.repository

import com.eltavine.duckdetector.capability.attestation.data.AttestationSnapshot
import com.eltavine.duckdetector.capability.attestation.data.BootConsistencyResult
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyId
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyText
import com.eltavine.duckdetector.features.bootloader.domain.bootloaderCopy
import com.eltavine.duckdetector.features.bootloader.domain.joinBootloaderCopySpaces
import com.eltavine.duckdetector.features.bootloader.domain.rawCopyArg

/**
 * Mirrors the canonical branch selection of BootConsistencyProbe using the attested snapshot and
 * the already-computed typed result booleans. No probe or detection logic is reimplemented.
 */
internal fun bootConsistencyDetailCopy(
    consistency: BootConsistencyResult,
    attestation: AttestationSnapshot,
): BootloaderCopyText {
    val root = attestation.rootOfTrust
        ?: return bootloaderCopy(BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_UNAVAILABLE)
    val issues = buildList {
        if (consistency.vbmetaDigestMismatch) {
            add(bootloaderCopy(BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_VBMETA_MISMATCH))
        }
        if (consistency.vbmetaDigestMissingWhileAttestedHashPresent) {
            add(bootloaderCopy(BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_VBMETA_MISSING))
        }
        if (consistency.verifiedBootHashAllZeros) {
            add(bootloaderCopy(BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_HASH_ZEROS))
        }
        if (consistency.verifiedBootKeyAllZeros) {
            add(bootloaderCopy(BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_KEY_ZEROS))
        }
    }
    if (issues.isNotEmpty()) {
        return joinBootloaderCopySpaces(issues)!!
    }
    val bootState = root.verifiedBootState?.trim()?.lowercase()
    val compareRuntimeDigest = bootState == "verified" || bootState == "self-signed"
    return when {
        bootState == "failed" -> bootloaderCopy(BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_FAILED)
        bootState == "unverified" ->
            bootloaderCopy(BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_UNVERIFIED)

        bootState == "verified" && root.deviceLocked == false ->
            bootloaderCopy(BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_VERIFIED_UNLOCKED)

        !consistency.runtimePropsAvailable ->
            bootloaderCopy(BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_PROP_UNAVAILABLE)

        !compareRuntimeDigest -> bootloaderCopy(
            BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_NOT_COMPARED,
            rawCopyArg(root.verifiedBootState ?: "Unknown"),
        )

        normalizeHexOrNull(root.verifiedBootHashHex) == null ->
            bootloaderCopy(BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_NO_HASH)

        normalizeHexOrNull(consistency.runtimeVbmetaDigest) == null ->
            bootloaderCopy(BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_RUNTIME_UNAVAILABLE)

        else -> bootloaderCopy(BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_MATCHED)
    }
}

private fun normalizeHexOrNull(raw: String?): String? {
    val cleaned = raw
        ?.filterNot { it.isWhitespace() || it == ':' }
        ?.lowercase()
        ?.takeIf { it.isNotBlank() }
    return cleaned?.takeIf { value -> value.all { it in '0'..'9' || it in 'a'..'f' } }
}
