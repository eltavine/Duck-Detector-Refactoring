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


package com.eltavine.duckdetector.features.selinux.presentation.typed

import com.eltavine.duckdetector.features.selinux.domain.SelinuxReport
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxHeadlineCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxCardCopy

/** Builds the complete localized projection of a report; canonical fields stay untouched. */
internal fun buildSelinuxCardCopy(report: SelinuxReport): SelinuxCardCopy = SelinuxCardCopy(
    title = selMsg(SelinuxHeadlineCopyKey.TITLE),
    subtitle = buildSubtitleCopy(report),
    verdict = buildVerdictCopy(report),
    summary = buildSummaryCopy(report),
    headerFacts = buildHeaderFactsCopy(report),
    stateRows = buildStateRowsCopy(report),
    impactItems = buildImpactItemsCopy(report),
    methodRows = buildMethodRowsCopy(report),
    policyRows = buildPolicyRowsCopy(report.policyAnalysis),
    policyNotes = buildPolicyNotesCopy(report.policyAnalysis),
    auditRows = buildAuditRowsCopy(report.auditIntegrity),
    auditNotes = buildAuditNotesCopy(report.auditIntegrity),
    deviceRows = buildDeviceRowsCopy(report),
    references = buildReferencesCopy(),
)
