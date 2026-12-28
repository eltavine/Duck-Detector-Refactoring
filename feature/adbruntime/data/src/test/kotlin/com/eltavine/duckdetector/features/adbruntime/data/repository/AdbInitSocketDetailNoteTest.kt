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

import com.eltavine.duckdetector.features.adbruntime.domain.AdbInitSocketDetailNote
import com.eltavine.duckdetector.features.adbruntime.domain.AdbProbeState
import com.eltavine.duckdetector.features.adbruntime.domain.AdbSocketPresence
import org.junit.Assert.assertEquals
import org.junit.Test

class AdbInitSocketDetailNoteTest {
    private val evidence = "listing=readable, socket=Permission denied, control=No such file or directory"

    @Test
    fun `every init socket observation keeps canonical evidence and carries its typed note`() {
        val expected = mapOf(
            AdbInitSocketObservation.PRESENT to Expected(
                AdbProbeState.OBSERVED,
                AdbSocketPresence.PRESENT,
                "stat(/dev/socket/adbd) succeeded, confirming the socket path was resolvable. $evidence",
                AdbInitSocketDetailNote.Present("/dev/socket/adbd", evidence),
            ),
            AdbInitSocketObservation.PRESENT_DENIED to Expected(
                AdbProbeState.OBSERVED,
                AdbSocketPresence.PRESENT_DENIED,
                "stat(/dev/socket/adbd) was refused on the socket inode while the sibling control path did " +
                    "not exist, so the inode is present and its label hides the attributes. $evidence",
                AdbInitSocketDetailNote.PresentDenied("/dev/socket/adbd", evidence),
            ),
            AdbInitSocketObservation.ABSENT to Expected(
                AdbProbeState.NOT_OBSERVED,
                AdbSocketPresence.ABSENT,
                "The directory could be resolved and no adbd entry or inode was observed. $evidence",
                AdbInitSocketDetailNote.Absent(evidence),
            ),
            AdbInitSocketObservation.DIRECTORY_DENIED to Expected(
                AdbProbeState.PERMISSION_REQUIRED,
                AdbSocketPresence.UNKNOWN,
                "This process cannot resolve names in /dev/socket, so socket presence is not observable. $evidence",
                AdbInitSocketDetailNote.DirectoryDenied("/dev/socket", evidence),
            ),
            AdbInitSocketObservation.UNKNOWN to Expected(
                AdbProbeState.UNAVAILABLE,
                AdbSocketPresence.UNKNOWN,
                "The socket probe produced no interpretable result. $evidence",
                AdbInitSocketDetailNote.Unknown(evidence),
            ),
        )
        assertEquals(AdbInitSocketObservation.entries.toSet(), expected.keys)
        for (observation in AdbInitSocketObservation.entries) {
            val snapshot = AdbInitSocketProbe.initSocketSnapshot(observation, evidence)
            val wanted = expected.getValue(observation)
            assertEquals(observation.name, wanted.state, snapshot.state)
            assertEquals(observation.name, wanted.presence, snapshot.presence)
            assertEquals(observation.name, wanted.canonical, snapshot.detail)
            assertEquals(observation.name, wanted.note, snapshot.detailNote)
        }
    }

    @Test
    fun `unknown init socket observation stays unavailable without inventing evidence`() {
        val snapshot = AdbInitSocketProbe.initSocketSnapshot(AdbInitSocketObservation.UNKNOWN, "raw")

        assertEquals(AdbProbeState.UNAVAILABLE, snapshot.state)
        assertEquals(AdbSocketPresence.UNKNOWN, snapshot.presence)
        assertEquals("The socket probe produced no interpretable result. raw", snapshot.detail)
        assertEquals(AdbInitSocketDetailNote.Unknown("raw"), snapshot.detailNote)
    }

    private data class Expected(
        val state: AdbProbeState,
        val presence: AdbSocketPresence,
        val canonical: String,
        val note: AdbInitSocketDetailNote,
    )
}
