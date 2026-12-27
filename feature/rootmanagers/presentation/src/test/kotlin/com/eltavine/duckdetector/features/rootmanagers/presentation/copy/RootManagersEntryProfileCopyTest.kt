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

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.rootmanagers.domain.CertificateFingerprint
import com.eltavine.duckdetector.features.rootmanagers.domain.ProfileScanState
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerAnchor
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerConfidence
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.assertLiteral
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.assertStatus
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.count
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.entry
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.keysIn
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.literalArg
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.messageOf
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.nested
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.scan
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RootManagersEntryProfileCopyTest {
    private val mapper = RootManagersRowsCopyMapper()

    @Test
    fun entryRowKeepsRawIdentityAndBuildsWholeTypedDetail() {
        val entry = entry(
            profileUserId = 10,
            anchors = RootManagerAnchor.entries.toSet(),
            confidence = RootManagerConfidence.HIGH,
            certificate = CertificateFingerprint(32, "abc123"),
            payloads = linkedSetOf("payload.bin", "libzl.dylib"),
            hides = true,
        )

        val row = mapper.entryRow(entry)

        assertLiteral(row.label, "Magisk (com.topjohnwu.magisk)")
        messageOf(row.value, RootManagersCopyKey.CONFIDENCE_HIGH)
        assertStatus(DetectorStatus.danger(), row.status)
        assertEquals(
            """
            Root manager match
            Family: Magisk
            Package: com.topjohnwu.magisk
            Label: Magisk
            Profile user id: 10
            Confidence: high
            Anchors: signing certificate, native payload, package name, application class, application class name, zygote preload, label, launcher class
            Signing key: 32 bytes, sha256 abc123
            Native payloads: payload.bin, libzl.dylib
            Launcher icon hidden: true
            Component class: com.topjohnwu.magisk.ui.MainActivity
            Application class: com.topjohnwu.magisk.App
            Source dir: /data/app/~~magisk/base.apk
            UID: 10123
            First install time: 1700000000000
            """.trimIndent(),
            row.hiddenCopyText,
        )
        val detail = messageOf(requireNotNull(row.detail), RootManagersCopyKey.ENTRY_DETAIL)
        assertEquals(5, detail.args.size)
        assertEquals(10L, count(detail.args[0]))
        assertEquals(
            RootManagerAnchor.entries.map { it.copyKey() }.toSet() + RootManagersCopyKey.LIST_COMMA,
            keysIn(nested(detail.args[1])),
        )
        val signed = messageOf(nested(detail.args[2]), RootManagersCopyKey.ENTRY_SIGNED_WITH_KEY)
        assertEquals("Magisk", literalArg(signed.args.single()))
        val payload = messageOf(nested(detail.args[3]), RootManagersCopyKey.ENTRY_PAYLOAD)
        assertEquals("payload.bin, libzl.dylib", literalArg(payload.args.single()))
        messageOf(nested(detail.args[4]), RootManagersCopyKey.ENTRY_ICON_HIDDEN)
        assertEquals(false, row.detailMonospace)
    }

    @Test
    fun everyAnchorKeepsItsOwnSemanticKeyAndOrderedSingleList() {
        for (anchor in RootManagerAnchor.entries) {
            val row = mapper.entryRow(entry(anchors = setOf(anchor), confidence = RootManagerConfidence.LOW))
            val detail = messageOf(requireNotNull(row.detail), RootManagersCopyKey.ENTRY_DETAIL)
            messageOf(nested(detail.args[1]), anchor.copyKey())
            assertEquals("", literalArg(detail.args[2]))
            assertEquals("", literalArg(detail.args[3]))
            assertEquals("", literalArg(detail.args[4]))
            assertStatus(DetectorStatus.info(InfoKind.SUPPORT), row.status)
            assertTrue(row.hiddenCopyText?.contains("Anchors: ${anchor.displayName}") == true)
        }
    }

    @Test
    fun confidenceSelectsTypedValueAndStatusWhileConcealmentIsTyped() {
        val expectations = listOf(
            Triple(RootManagerConfidence.HIGH, RootManagersCopyKey.CONFIDENCE_HIGH, DetectorStatus.warning()),
            Triple(RootManagerConfidence.MEDIUM, RootManagersCopyKey.CONFIDENCE_MEDIUM, DetectorStatus.warning()),
            Triple(
                RootManagerConfidence.LOW,
                RootManagersCopyKey.CONFIDENCE_LOW,
                DetectorStatus.info(InfoKind.SUPPORT),
            ),
        )
        for ((confidence, key, status) in expectations) {
            val visible = mapper.entryRow(entry(confidence = confidence))
            messageOf(visible.value, key)
            assertStatus(status, visible.status)
            val hidden = mapper.entryRow(entry(confidence = confidence, hides = true))
            val expected = if (confidence == RootManagerConfidence.LOW) status else DetectorStatus.danger()
            assertStatus(expected, hidden.status)
            val detail = messageOf(requireNotNull(hidden.detail), RootManagersCopyKey.ENTRY_DETAIL)
            messageOf(nested(detail.args[4]), RootManagersCopyKey.ENTRY_ICON_HIDDEN)
        }
    }

    @Test
    fun entryWithoutOptionalEvidenceLeavesEmptySlotsButKeepsRawDiagnostic() {
        val entry = entry(anchors = emptySet(), confidence = RootManagerConfidence.LOW)
        val row = mapper.entryRow(entry)

        assertLiteral(row.label, "Magisk (com.topjohnwu.magisk)")
        messageOf(row.value, RootManagersCopyKey.CONFIDENCE_LOW)
        val detail = messageOf(requireNotNull(row.detail), RootManagersCopyKey.ENTRY_DETAIL)
        assertLiteral(nested(detail.args[1]), "")
        assertEquals("", literalArg(detail.args[2]))
        assertEquals("", literalArg(detail.args[3]))
        assertEquals("", literalArg(detail.args[4]))
        assertEquals(true, row.hiddenCopyText?.contains("Signing key: no catalogued key"))
        assertEquals(true, row.hiddenCopyText?.contains("Native payloads: none"))
    }

    @Test
    fun profileRowCoversSearchedEmptyAndDeniedWithRawDiagnostics() {
        val searched = scan(userId = 10, appsChecked = 42, launcherActivities = 7)
        val visible = mapper.profileRow(searched, emptyList())
        messageOf(visible.label, RootManagersCopyKey.LABEL_USER).also { label ->
            assertEquals(10L, count(label.args.single()))
        }
        messageOf(visible.value, RootManagersCopyKey.PROFILE_VALUE_SEARCHED).also { value ->
            assertEquals(42L, count(value.args.single()))
        }
        assertStatus(DetectorStatus.allClear(), visible.status)
        assertNull(visible.detail)
        assertEquals(
            "Root Managers profile scan\nProfile user id: 10\nState: SEARCHED\n" +
                "Launcher activities seen: 7\nApps checked: 42",
            visible.hiddenCopyText,
        )

        val empty = mapper.profileRow(scan(10, ProfileScanState.EMPTY), emptyList())
        messageOf(empty.label, RootManagersCopyKey.LABEL_USER)
        messageOf(empty.value, RootManagersCopyKey.VALUE_NOT_OBSERVED)
        assertStatus(DetectorStatus.info(InfoKind.SUPPORT), empty.status)

        val denied = mapper.profileRow(scan(10, ProfileScanState.DENIED), emptyList())
        messageOf(denied.value, RootManagersCopyKey.VALUE_DENIED)
        assertStatus(DetectorStatus.info(InfoKind.ERROR), denied.status)
        assertEquals(true, denied.hiddenCopyText?.contains("State: DENIED"))
    }

    @Test
    fun profileRowWithMatchesUsesCountsAndHighestTypedStatus() {
        val searched = scan(userId = 0, appsChecked = 42)
        val low = entry(confidence = RootManagerConfidence.LOW, profileUserId = 0)
        val medium = entry(confidence = RootManagerConfidence.MEDIUM, profileUserId = 0)
        val high = entry(confidence = RootManagerConfidence.HIGH, profileUserId = 0)
        val concealed = entry(confidence = RootManagerConfidence.HIGH, hides = true, profileUserId = 0)

        val weak = mapper.profileRow(searched, listOf(low))
        val weakValue = messageOf(weak.value, RootManagersCopyKey.PROFILE_VALUE_SEARCHED_MATCHED)
        assertEquals(listOf(42L, 1L), weakValue.args.map(::count))
        assertStatus(DetectorStatus.info(InfoKind.SUPPORT), weak.status)

        assertStatus(DetectorStatus.warning(), mapper.profileRow(searched, listOf(low, medium)).status)
        assertStatus(DetectorStatus.danger(), mapper.profileRow(searched, listOf(high, concealed, low)).status)
        val dangerValue = messageOf(
            mapper.profileRow(searched, listOf(high, concealed, low)).value,
            RootManagersCopyKey.PROFILE_VALUE_SEARCHED_MATCHED,
        )
        assertEquals(listOf(42L, 3L), dangerValue.args.map(::count))
        assertStatus(
            DetectorStatus.info(InfoKind.SUPPORT),
            mapper.profileRow(scan(0, ProfileScanState.EMPTY), listOf(high)).status,
        )
    }

    private fun RootManagerAnchor.copyKey(): RootManagersCopyKey = when (this) {
        RootManagerAnchor.SIGNING_CERTIFICATE -> RootManagersCopyKey.ANCHOR_SIGNING_CERTIFICATE
        RootManagerAnchor.NATIVE_PAYLOAD -> RootManagersCopyKey.ANCHOR_NATIVE_PAYLOAD
        RootManagerAnchor.PACKAGE_NAME -> RootManagersCopyKey.ANCHOR_PACKAGE_NAME
        RootManagerAnchor.APPLICATION_CLASS -> RootManagersCopyKey.ANCHOR_APPLICATION_CLASS
        RootManagerAnchor.APPLICATION_CLASS_NAME -> RootManagersCopyKey.ANCHOR_APPLICATION_CLASS_NAME
        RootManagerAnchor.ZYGOTE_PRELOAD -> RootManagersCopyKey.ANCHOR_ZYGOTE_PRELOAD
        RootManagerAnchor.LABEL -> RootManagersCopyKey.ANCHOR_LABEL
        RootManagerAnchor.LAUNCHER_CLASS -> RootManagersCopyKey.ANCHOR_LAUNCHER_CLASS
    }
}
