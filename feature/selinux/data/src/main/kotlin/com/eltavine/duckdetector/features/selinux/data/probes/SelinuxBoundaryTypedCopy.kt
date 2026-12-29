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

package com.eltavine.duckdetector.features.selinux.data.probes

import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxIsolatedProbeSnapshot
import com.eltavine.duckdetector.features.selinux.data.native.SelinuxTiocstiBoundarySnapshot
import com.eltavine.duckdetector.features.selinux.data.text.argNested
import com.eltavine.duckdetector.features.selinux.data.text.argRaw
import com.eltavine.duckdetector.features.selinux.data.text.uiMsg
import com.eltavine.duckdetector.features.selinux.domain.SelinuxIsolatedBoundaryVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxMode
import com.eltavine.duckdetector.features.selinux.domain.SelinuxTiocstiBoundaryVerdict
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText
import com.eltavine.duckdetector.features.selinux.domain.copy.copyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxDiagnosticCopyKey as K

/**
 * Typed versions of the boundary probes' status and detail text. The probes keep their canonical
 * English `status`/`details` fields untouched for export; these templates localize only presentation.
 * Every technical value (mode, UID, context, errno, raw snapshot reason) is passed as a raw argument.
 */
internal fun tiocstiBoundaryEvidence(
    snapshot: SelinuxTiocstiBoundarySnapshot,
    mode: SelinuxMode,
): SelinuxText = uiMsg(
    K.DETAIL_TIOCSTI_BOUNDARY_EVIDENCE,
    argRaw(mode.name),
    argRaw(snapshot.uid),
    argRaw(snapshot.context.ifEmpty { "<unreadable>" }),
    argRaw(snapshot.tracerPid),
    argRaw(snapshot.ptmxOpenErrno),
    argRaw(snapshot.ptn),
    argRaw(snapshot.tiocgptnErrno),
    argRaw(snapshot.tiocsptlckErrno),
    argRaw(snapshot.ptsOpenErrno),
    argRaw(snapshot.tiocstiRet),
    argRaw(snapshot.tiocstiErrno),
)

internal fun isolatedBoundaryEvidence(
    snapshot: SelinuxIsolatedProbeSnapshot,
    mode: SelinuxMode,
): SelinuxText = uiMsg(
    K.DETAIL_ISOLATED_BOUNDARY_EVIDENCE,
    argRaw(mode.name),
    argRaw(snapshot.uid),
    argRaw(snapshot.context.ifEmpty { "<unreadable>" }),
    argRaw(snapshot.tracerPid),
    argRaw(snapshot.dataDir.ifEmpty { "<unavailable>" }),
    argRaw(snapshot.statRet),
    argRaw(snapshot.statErrno),
    argRaw(snapshot.enforceState.name),
    argRaw(snapshot.enforceValue?.toString() ?: "n/a"),
)

internal fun tiocstiStatusCopy(
    verdict: SelinuxTiocstiBoundaryVerdict,
    mode: SelinuxMode? = null,
): SelinuxText {
    val label = uiMsg(verdict.copyKey())
    val modeKey = when (mode) {
        null -> return label
        SelinuxMode.PERMISSIVE -> SelinuxCommonCopyKey.VALUE_PERMISSIVE
        SelinuxMode.DISABLED -> SelinuxCommonCopyKey.VALUE_DISABLED
        else -> return label
    }
    return uiMsg(K.STATUS_BOUNDARY_VERDICT_WITH_MODE, argNested(label), argNested(uiMsg(modeKey)))
}

internal fun isolatedStatusCopy(verdict: SelinuxIsolatedBoundaryVerdict): SelinuxText =
    uiMsg(verdict.copyKey())

internal fun boundaryDetailCopy(
    evidence: SelinuxText,
    reason: String?,
    note: SelinuxText? = null,
): List<SelinuxText> = buildList {
    add(evidence)
    reason?.let { add(uiMsg(K.DETAIL_BOUNDARY_REASON, argRaw(it))) }
    note?.let(::add)
}
