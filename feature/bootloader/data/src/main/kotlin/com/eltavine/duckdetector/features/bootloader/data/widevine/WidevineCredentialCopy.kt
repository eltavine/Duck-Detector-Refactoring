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

package com.eltavine.duckdetector.features.bootloader.data.widevine

import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyId
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyArg
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyText
import com.eltavine.duckdetector.features.bootloader.domain.bootloaderCopy
import com.eltavine.duckdetector.features.bootloader.domain.joinBootloaderCopyLines
import com.eltavine.duckdetector.features.bootloader.domain.rawCopyArg
import com.eltavine.duckdetector.features.bootloader.domain.textCopyArg
import java.util.Locale

private fun WidevinePropertyRead.normalizedSecurityLevel(): String? =
    value?.trim()?.takeIf { it.isNotEmpty() }?.uppercase(Locale.ROOT)

private fun WidevinePropertyRead.normalizedSystemId(): String? =
    value?.trim()?.takeIf { it.isNotEmpty() }

private fun String?.displayValue(): String = this ?: "unavailable"

private fun WidevineDrmError.numericDescription(): String = buildString {
    append(stage.name)
    append('(')
    append(kind.name)
    errorCode?.let { append(",code=$it") }
    vendorError?.let { append(",vendor=$it") }
    oemError?.let { append(",oem=$it") }
    errorContext?.let { append(",context=$it") }
    transient?.let { append(",transient=$it") }
    append(')')
}

private fun credentialValueId(value: String): BootloaderCopyId? = when (value) {
    "Unsupported" -> BootloaderCopyId.VALUE_UNSUPPORTED
    "Unavailable" -> BootloaderCopyId.VALUE_UNAVAILABLE
    "Security level unavailable" -> BootloaderCopyId.VALUE_SECURITY_LEVEL_UNAVAILABLE
    "Sentinel ID and lower session" -> BootloaderCopyId.VALUE_WIDEVINE_SENTINEL_AND_LOWER_SESSION
    "Sentinel system ID" -> BootloaderCopyId.VALUE_WIDEVINE_SENTINEL_SYSTEM_ID
    "Lower security session" -> BootloaderCopyId.VALUE_WIDEVINE_LOWER_SESSION
    "Session inconclusive" -> BootloaderCopyId.VALUE_WIDEVINE_SESSION_INCONCLUSIVE
    "Session level unavailable" -> BootloaderCopyId.VALUE_WIDEVINE_SESSION_LEVEL_UNAVAILABLE
    "Maximum security constrained" -> BootloaderCopyId.VALUE_WIDEVINE_MAX_SESSION_CONSTRAINED
    "System ID unavailable" -> BootloaderCopyId.VALUE_WIDEVINE_SYSTEM_ID_UNAVAILABLE
    "Consistent" -> BootloaderCopyId.VALUE_CONSISTENT
    "Partial" -> BootloaderCopyId.VALUE_PARTIAL
    else -> null
}

private fun parityValueId(value: String): BootloaderCopyId? = when (value) {
    "Native unavailable" -> BootloaderCopyId.VALUE_NATIVE_UNAVAILABLE
    "Mismatch" -> BootloaderCopyId.VALUE_MISMATCH
    "Aligned" -> BootloaderCopyId.VALUE_ALIGNED
    "Partial" -> BootloaderCopyId.VALUE_PARTIAL
    else -> null
}

private fun unavailableCopy(): BootloaderCopyText =
    bootloaderCopy(BootloaderCopyId.TOKEN_UNAVAILABLE)

private fun capabilityCopy(supported: Boolean?): BootloaderCopyText = when (supported) {
    true -> bootloaderCopy(BootloaderCopyId.TOKEN_SUPPORTED)
    false -> bootloaderCopy(BootloaderCopyId.TOKEN_UNSUPPORTED)
    null -> bootloaderCopy(BootloaderCopyId.TOKEN_UNAVAILABLE_UPPER)
}

private fun credentialAvailabilityArg(snapshot: WidevineCredentialSnapshot): BootloaderCopyArg {
    return when {
        snapshot.credentialStatus != WidevineOperationStatus.SUCCESS ->
            rawCopyArg(snapshot.credentialStatus.name)

        snapshot.credentialAvailable == true ->
            textCopyArg(bootloaderCopy(BootloaderCopyId.TOKEN_AVAILABLE))

        else -> textCopyArg(bootloaderCopy(BootloaderCopyId.TOKEN_UNAVAILABLE_UPPER))
    }
}

private fun bootContextCopy(bootContext: WidevineBootContext): BootloaderCopyText = when {
    bootContext.rootOfTrustUnlocked ->
        bootloaderCopy(BootloaderCopyId.DETAIL_WIDEVINE_CONTEXT_UNLOCKED)

    bootContext.bootStateAppearsLocked ->
        bootloaderCopy(BootloaderCopyId.DETAIL_WIDEVINE_CONTEXT_LOCKED)

    else -> bootloaderCopy(BootloaderCopyId.DETAIL_WIDEVINE_CONTEXT_INCONCLUSIVE)
}

private fun buildCredentialDetailCopy(
    snapshot: WidevineCredentialSnapshot,
    bootContext: WidevineBootContext,
): BootloaderCopyText {
    val common = listOf(
        rawCopyArg(snapshot.javaSecurityLevel.normalizedSecurityLevel().displayValue()),
        rawCopyArg(snapshot.javaSystemId.normalizedSystemId().displayValue()),
        textCopyArg(capabilityCopy(snapshot.hardwareSecureAllSupported)),
        rawCopyArg(snapshot.actualSessionSecurityLevel?.name ?: snapshot.sessionStatus.name),
        credentialAvailabilityArg(snapshot),
        rawCopyArg(snapshot.keyRequestStatus.name),
        textCopyArg(bootContextCopy(bootContext)),
    )
    return if (snapshot.errors.isNotEmpty()) {
        val args = common.toMutableList()
        args += rawCopyArg(snapshot.errors.joinToString(", ") { it.numericDescription() })
        bootloaderCopy(
            BootloaderCopyId.DETAIL_WIDEVINE_CREDENTIAL_ERRORS,
            *args.toTypedArray(),
        )
    } else {
        bootloaderCopy(BootloaderCopyId.DETAIL_WIDEVINE_CREDENTIAL, *common.toTypedArray())
    }
}

private fun parityValuesCopy(snapshot: WidevineCredentialSnapshot): BootloaderCopyText {
    return bootloaderCopy(
        BootloaderCopyId.DETAIL_WIDEVINE_PARITY_VALUES,
        rawCopyArg(snapshot.javaSecurityLevel.normalizedSecurityLevel().displayValue()),
        rawCopyArg(snapshot.native.securityLevel.normalizedSecurityLevel().displayValue()),
        rawCopyArg(snapshot.javaSystemId.normalizedSystemId().displayValue()),
        rawCopyArg(snapshot.native.systemId.normalizedSystemId().displayValue()),
    )
}

private fun parityDetailCopy(
    value: String,
    snapshot: WidevineCredentialSnapshot,
): BootloaderCopyText? = when (value) {
    "Native unavailable" ->
        bootloaderCopy(BootloaderCopyId.DETAIL_WIDEVINE_PARITY_NATIVE_UNAVAILABLE)

    "Mismatch" -> {
        val securityComparable = snapshot.javaSecurityLevel.status == WidevinePropertyStatus.AVAILABLE &&
            snapshot.native.securityLevel.status == WidevinePropertyStatus.AVAILABLE
        val systemIdComparable = snapshot.javaSystemId.status == WidevinePropertyStatus.AVAILABLE &&
            snapshot.native.systemId.status == WidevinePropertyStatus.AVAILABLE
        val securityMismatch = securityComparable &&
            snapshot.javaSecurityLevel.value != snapshot.native.securityLevel.value
        val systemIdMismatch = systemIdComparable &&
            snapshot.javaSystemId.value != snapshot.native.systemId.value
        val fields = buildList {
            if (securityMismatch) add("securityLevel")
            if (systemIdMismatch) add("systemId")
        }
        bootloaderCopy(
            BootloaderCopyId.DETAIL_WIDEVINE_PARITY_MISMATCH,
            rawCopyArg(fields.joinToString(", ")),
            textCopyArg(parityValuesCopy(snapshot)),
        )
    }

    "Aligned" -> parityValuesCopy(snapshot)

    "Partial" -> bootloaderCopy(
        BootloaderCopyId.DETAIL_WIDEVINE_PARITY_PARTIAL,
        textCopyArg(parityValuesCopy(snapshot)),
    )

    else -> null
}

private fun WidevineAssessmentFinding.withTypedCopy(
    snapshot: WidevineCredentialSnapshot,
    bootContext: WidevineBootContext,
): WidevineAssessmentFinding {
    val credential = id == "widevine_credential"
    val labelCopy = bootloaderCopy(
        if (credential) {
            BootloaderCopyId.ROW_WIDEVINE_CREDENTIAL
        } else {
            BootloaderCopyId.ROW_WIDEVINE_PARITY
        },
    )
    val valueCopy = (if (credential) credentialValueId(value) else parityValueId(value))
        ?.let(::bootloaderCopy)
    val detailCopy = if (credential) {
        if (value == "Unsupported" || value == "Unavailable") {
            bootloaderCopy(BootloaderCopyId.DETAIL_WIDEVINE_NO_VERDICT)
        } else {
            buildCredentialDetailCopy(snapshot, bootContext)
        }
    } else {
        parityDetailCopy(value, snapshot)
    }
    return copy(labelCopy = labelCopy, valueCopy = valueCopy, detailCopy = detailCopy)
}

/** Attaches typed copy without altering canonical finding text or classification outcomes. */
internal fun WidevineCredentialAssessment.withTypedCopy(
    snapshot: WidevineCredentialSnapshot,
    bootContext: WidevineBootContext,
): WidevineCredentialAssessment {
    val typedFindings = findings.map { it.withTypedCopy(snapshot, bootContext) }
    val lines = typedFindings.mapNotNull { finding ->
        val label = finding.labelCopy ?: return@mapNotNull null
        val value = finding.valueCopy ?: return@mapNotNull null
        val detail = finding.detailCopy ?: return@mapNotNull null
        bootloaderCopy(
            BootloaderCopyId.DETAIL_WIDEVINE_METHOD_LINE,
            textCopyArg(label),
            textCopyArg(value),
            textCopyArg(detail),
        )
    }.takeIf { it.size == typedFindings.size }
    return copy(
        findings = typedFindings,
        methodDetailCopy = lines?.let(::joinBootloaderCopyLines),
    )
}
