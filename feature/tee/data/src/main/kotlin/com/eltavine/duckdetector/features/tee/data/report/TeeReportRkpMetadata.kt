package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceTopic
import com.eltavine.duckdetector.features.tee.domain.TeeRkpState
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeRowCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey

internal fun rkpVerifiedBootFact(rkp: TeeRkpState): TeeEvidenceItem? {
    if (!rkp.serverSigned) return null
    val state = rkp.provisioningVerifiedBootState ?: return null
    return fact(
        "RKP verified boot",
        "RKP provisioning recorded vb_state=\"$state\" (key 8). The current boot state may differ.",
        if (state == "green") TeeSignalLevel.PASS else TeeSignalLevel.WARN,
        topic = TeeEvidenceTopic.RKP,
        copy = evidenceCopy(
            TeeRowCopyKey.ROW_RKP_VERIFIED_BOOT,
            copyMessage(TeeIndicatorCopyKey.IND_RKP_VERIFIED_BOOT_BODY, rawArg(state)),
        ),
    )
}

internal fun rkpBuildMetadataValue(rkp: TeeRkpState): String = buildString {
    when {
        !rkp.serverSigned -> append("Unavailable: provisioning info was not authenticated by the local chain.")
        rkp.buildMetadata != null -> {
            append("Provisioning key 5 (CBOR): ")
            append(rkp.buildMetadata)
            append(" Fingerprint and VBMeta were not compared with the current build: ")
            append("their certificate field mapping is undocumented. ")
            append("Provisioning metadata may predate a system update.")
        }
        rkp.provisioningInfoIssue != null -> append("Unavailable: provisioning info was not fully decoded.")
        else -> append("Provisioning key 5 was not included in this certificate.")
    }
    rkp.provisioningInfoIssue?.let {
        append(" ")
        append(it)
    }
    append(" Informational only: approval fields have undocumented semantics. ")
    append("CTS status cannot be determined from these fields, including on RKP V3.")
}

/**
 * Typed counterpart of [rkpBuildMetadataValue]. The raw CBOR diagnostic and raw provisioning
 * parser messages travel as arguments; the fixed framing and the provenance warning are
 * localized. Canonical wording and branch order mirror the value function above.
 */
internal fun rkpBuildMetadataCopy(rkp: TeeRkpState): TeeText {
    val metadata = rkp.buildMetadata
    val base = when {
        !rkp.serverSigned -> copyMessage(TeeValueCopyKey.VAL_RKP_META_NOT_AUTHENTICATED)
        metadata != null -> copyMessage(
            TeeValueCopyKey.VAL_RKP_META_METADATA,
            rawArg(metadata),
        )
        rkp.provisioningInfoIssue != null -> copyMessage(TeeValueCopyKey.VAL_RKP_META_NOT_DECODED)
        else -> copyMessage(TeeValueCopyKey.VAL_RKP_META_NOT_INCLUDED)
    }
    val issue = rkp.provisioningInfoIssue?.let { canonical ->
        rkp.provisioningInfoIssueCopy ?: rawBody(canonical)
    }
    val parts = buildList {
        add(base)
        issue?.let(::add)
        add(copyMessage(TeeValueCopyKey.VAL_RKP_META_INFORMATIONAL))
    }
    return joinSpaceCopy(parts)
}

internal fun joinSpaceCopy(parts: List<TeeText>): TeeText =
    joinWith(TeeValueCopyKey.VAL_LIST_SPACE_PAIR, parts)
