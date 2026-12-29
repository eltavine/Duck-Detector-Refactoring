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

package com.eltavine.duckdetector.features.adbruntime.data.repository

import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsDetailNote
import com.eltavine.duckdetector.features.adbruntime.domain.AdbMdnsServiceKind
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProbeState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AdbMdnsTallyDetailNoteTest {
    private val modern = listOf(AdbMdnsServiceKind.TLS_CONNECT, AdbMdnsServiceKind.LEGACY_TCP)

    @Test
    fun `browse failure keeps its typed note together with the raw report line`() {
        val note = AdbMdnsDetailNote.BrowseFailed("_adb-tls-connect._tcp", "raw browse failure")
        val tally = AdbMdnsTally(modern)

        tally.discoveryFailed(AdbMdnsServiceKind.TLS_CONNECT, "raw browse failure", permission = false, note = note)

        val snapshot = tally.snapshot()
        assertEquals(AdbProbeState.UNAVAILABLE, snapshot.state)
        assertEquals(AdbMdnsServiceKind.TLS_CONNECT, snapshot.serviceKind)
        assertEquals("raw browse failure", snapshot.detail)
        assertEquals(note, snapshot.detailNote)
    }

    @Test
    fun `first resolve failure owns both raw detail and typed note`() {
        val first = AdbMdnsDetailNote.ResolveFailed("_adb-tls-connect._tcp", 3, "raw resolve failure")
        val tally = AdbMdnsTally(modern)

        tally.resolveFailed(AdbMdnsServiceKind.TLS_CONNECT, "first raw detail", permission = false, note = first)
        tally.resolveFailed(
            AdbMdnsServiceKind.LEGACY_TCP,
            "second raw detail",
            permission = false,
            note = AdbMdnsDetailNote.DiscoveryStartFailed("_adb._tcp", 0),
        )

        val snapshot = tally.snapshot()
        assertEquals(AdbProbeState.UNAVAILABLE, snapshot.state)
        assertEquals("first raw detail", snapshot.detail)
        assertEquals(first, snapshot.detailNote)
    }

    @Test
    fun `permission denial keeps its kind evidence and typed permission note`() {
        val tally = AdbMdnsTally(modern)

        tally.resolveFailed(
            AdbMdnsServiceKind.LEGACY_TCP,
            "denied by platform",
            permission = true,
            note = AdbMdnsDetailNote.PermissionRequirement,
        )

        val snapshot = tally.snapshot()
        assertEquals(AdbProbeState.PERMISSION_REQUIRED, snapshot.state)
        assertEquals(AdbMdnsServiceKind.LEGACY_TCP, snapshot.serviceKind)
        assertEquals("denied by platform", snapshot.detail)
        assertEquals(AdbMdnsDetailNote.PermissionRequirement, snapshot.detailNote)
    }

    @Test
    fun `empty window names the browsed service types while keeping canonical detail`() {
        val both = AdbMdnsTally(modern).snapshot()
        assertEquals(AdbProbeState.NOT_OBSERVED, both.state)
        assertEquals(
            AdbMdnsDetailNote.NoLocalService("_adb-tls-connect._tcp", "_adb._tcp"),
            both.detailNote,
        )
        assertEquals(
            "No local _adb-tls-connect._tcp or _adb._tcp service was resolved during the discovery window.",
            both.detail,
        )

        val legacyOnly = AdbMdnsTally(listOf(AdbMdnsServiceKind.LEGACY_TCP)).snapshot()
        assertEquals(AdbMdnsDetailNote.NoLocalService("_adb._tcp"), legacyOnly.detailNote)
        assertEquals(
            "No local _adb._tcp service was resolved during the discovery window.",
            legacyOnly.detail,
        )
    }

    @Test
    fun `failure without a typed note stays on the raw fallback`() {
        val tally = AdbMdnsTally(modern)

        tally.resolveFailed(AdbMdnsServiceKind.LEGACY_TCP, "untyped platform failure", permission = false)

        assertEquals("untyped platform failure", tally.snapshot().detail)
        assertNull(tally.snapshot().detailNote)
    }
}
