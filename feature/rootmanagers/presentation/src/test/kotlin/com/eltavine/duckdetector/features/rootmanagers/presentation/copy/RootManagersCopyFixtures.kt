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

package com.eltavine.duckdetector.features.rootmanagers.presentation.copy

import com.eltavine.duckdetector.capability.packageinventory.domain.InstalledPackageVisibility
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.rootmanagers.domain.CertificateFingerprint
import com.eltavine.duckdetector.features.rootmanagers.domain.ProfileScanState
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerAnchor
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerConfidence
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerEntry
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerFamily
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersCoverage
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersProfileScan
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersReport
import com.eltavine.duckdetector.features.rootmanagers.presentation.model.RootManagersCardCopy
import com.eltavine.duckdetector.features.rootmanagers.presentation.model.RootManagersDetailRowCopy

internal object RootManagersCopyFixtures {
    fun entry(
        family: RootManagerFamily = RootManagerFamily.MAGISK,
        packageName: String = "com.topjohnwu.magisk",
        displayName: String = "Magisk",
        profileUserId: Int = 0,
        anchors: Set<RootManagerAnchor> = setOf(RootManagerAnchor.PACKAGE_NAME),
        confidence: RootManagerConfidence = RootManagerConfidence.HIGH,
        certificate: CertificateFingerprint? = null,
        payloads: Set<String> = emptySet(),
        hides: Boolean = false,
    ) = RootManagerEntry(
        family = family,
        packageName = packageName,
        displayName = displayName,
        profileUserId = profileUserId,
        componentClassName = "com.topjohnwu.magisk.ui.MainActivity",
        applicationClassName = "com.topjohnwu.magisk.App",
        sourceDir = "/data/app/~~magisk/base.apk",
        uid = 10123,
        firstInstallTime = 1_700_000_000_000L,
        anchors = anchors,
        confidence = confidence,
        matchedCertificate = certificate,
        matchedPayloads = payloads,
        hidesLauncherIcon = hides,
    )

    fun scan(
        userId: Int = 0,
        state: ProfileScanState = ProfileScanState.SEARCHED,
        launcherActivities: Int = 12,
        appsChecked: Int = 52,
    ) = RootManagersProfileScan(userId, state, launcherActivities, appsChecked)

    fun completeCoverage(): RootManagersCoverage = RootManagersCoverage(
        callerSelfObserved = true,
        packageVisibility = InstalledPackageVisibility.FULL,
        certificatesRead = 4,
        payloadDirectoriesRead = 2,
    )

    fun healthyReport(
        entries: List<RootManagerEntry> = emptyList(),
        scans: List<RootManagersProfileScan> = listOf(scan()),
        coverage: RootManagersCoverage = completeCoverage(),
        issues: List<String> = emptyList(),
    ): RootManagersReport = RootManagersReport.evaluated(entries, scans, coverage, issues)

    fun messageOf(text: UiText, key: RootManagersCopyKey): UiText.Message {
        if (text !is UiText.Message) throw AssertionError("Expected Message($key) but was $text")
        if (text.key != key) throw AssertionError("Expected $key but was ${text.key}")
        return text
    }

    fun assertLiteral(text: UiText, expected: String) {
        if (text != UiText.Literal(expected)) throw AssertionError("Expected Literal($expected) but was $text")
    }

    fun count(arg: TextArg): Long = when (arg) {
        is TextArg.Count -> arg.value
        else -> throw AssertionError("Expected Count but was $arg")
    }

    fun literalArg(arg: TextArg): String = when (arg) {
        is TextArg.Literal -> arg.value
        else -> throw AssertionError("Expected Literal arg but was $arg")
    }

    fun nested(arg: TextArg): UiText = when (arg) {
        is TextArg.Nested -> arg.text
        else -> throw AssertionError("Expected Nested arg but was $arg")
    }

    fun assertStatus(expected: DetectorStatus, actual: DetectorStatus) {
        if (expected.severity != actual.severity || expected.infoKind != actual.infoKind) {
            throw AssertionError("Expected status $expected but was $actual")
        }
    }

    fun keysIn(text: UiText): Set<RootManagersCopyKey> = when (text) {
        is UiText.Literal -> emptySet()
        is UiText.Message -> setOf(text.key as RootManagersCopyKey) + text.args.flatMap(::keysInArg)
        is UiText.Plural -> setOf(text.key as RootManagersCopyKey) + text.args.flatMap(::keysInArg)
    }

    private fun keysInArg(arg: TextArg): Set<RootManagersCopyKey> = when (arg) {
        is TextArg.Nested -> keysIn(arg.text)
        is TextArg.Count, is TextArg.Literal -> emptySet()
    }

    fun keysIn(rows: List<RootManagersDetailRowCopy>): Set<RootManagersCopyKey> = rows.flatMapTo(mutableSetOf()) {
        keysIn(it.label) + keysIn(it.value) + (it.detail?.let(::keysIn) ?: emptySet())
    }

    fun keysIn(card: RootManagersCardCopy): Set<RootManagersCopyKey> = buildSet {
        addAll(keysIn(card.title))
        addAll(keysIn(card.subtitle))
        addAll(keysIn(card.verdict))
        addAll(keysIn(card.summary))
        addAll(keysIn(card.entryRows))
        addAll(keysIn(card.profileRows))
        addAll(keysIn(card.scanRows))
        addAll(keysIn(card.headerFacts))
        addAll(keysIn(card.impactRows))
        addAll(keysIn(card.methodRows))
        addAll(keysIn(card.sections.matches))
        addAll(keysIn(card.sections.profiles))
        addAll(keysIn(card.sections.impact))
        addAll(keysIn(card.sections.methods))
        addAll(keysIn(card.sections.scan))
    }
}
