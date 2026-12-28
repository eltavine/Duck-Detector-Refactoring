package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceTopic
import com.eltavine.duckdetector.features.tee.domain.TeeRkpState
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeRowCopyKey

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
