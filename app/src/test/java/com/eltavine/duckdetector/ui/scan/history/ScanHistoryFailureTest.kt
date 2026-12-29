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

package com.eltavine.duckdetector.ui.scan.history

import com.eltavine.duckdetector.features.dashboard.presentation.model.HistoricalVerdict
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanHistoryFailureTest {
    @Test
    fun factoryPreservesEveryKindWithAndWithoutNativeDiagnostic() {
        for (kind in ScanHistoryFailureKind.entries) {
            val detail = "  native detail: %1\$s / 原因\n"
            val withMessage = ScanHistoryFailure.from(kind, IOException(detail))
            assertEquals(ScanHistoryFailure(kind, detail), withMessage)

            val withoutMessage = ScanHistoryFailure.from(kind, IOException())
            assertEquals(ScanHistoryFailure(kind, null), withoutMessage)

            val emptyMessage = ScanHistoryFailure.from(kind, IOException(""))
            assertEquals(ScanHistoryFailure(kind, ""), emptyMessage)
        }
    }

    @Test
    fun loadFailureKeepsLoadKindAndOriginalExceptionMessage() = runTest {
        val folder = Files.createTempDirectory("duck-history-load-failure").toFile()
        try {
            val journal = ScanHistoryJournal(folder)
            var thrown: IOException? = null
            try {
                journal.load()
            } catch (error: IOException) {
                thrown = error
            }
            assertNotNull(thrown)
            val failed = journal.issue.value as ScanHistoryJournal.Issue.Failed
            assertEquals(ScanHistoryFailureKind.LOAD, failed.reason.kind)
            assertNotNull(failed.reason.rawDetail)
            assertEquals(thrown?.message, failed.reason.rawDetail)
            assertEquals(0L, journal.counts.value.coloredTotal)
        } finally {
            folder.deleteRecursively()
        }
    }

    @Test
    fun saveFailureKeepsSaveKindAndRawNativeDiagnostic() = runTest {
        val folder = Files.createTempDirectory("duck-history-save-failure").toFile()
        try {
            val file = File(folder, "events.bin")
            val journal = ScanHistoryJournal(file)
            journal.record(UUID.randomUUID(), 1, 10L, HistoricalVerdict.CLEAR)
            assertTrue(file.delete())
            assertTrue(file.mkdir())
            journal.enqueue(UUID.randomUUID(), 2, 20L, HistoricalVerdict.CLEAR)
            val issue = withContext(Dispatchers.IO) {
                withTimeout(10_000) {
                    journal.issue.first { it is ScanHistoryJournal.Issue.Failed }
                }
            } as ScanHistoryJournal.Issue.Failed
            assertEquals(ScanHistoryFailureKind.SAVE, issue.reason.kind)
            val rawDetail = issue.reason.rawDetail
            assertNotNull(rawDetail)
            assertTrue(rawDetail!!.isNotBlank())
            assertEquals(1L, journal.counts.value.clear)
        } finally {
            folder.deleteRecursively()
        }
    }

    @Test
    fun directoryFailureHasCreateKindAndNoInventedDiagnostic() = runTest {
        val folder = Files.createTempDirectory("duck-history-create-failure").toFile()
        try {
            val blocker = File(folder, "not-a-directory")
            blocker.writeBytes(byteArrayOf(1))
            assertTrue(blocker.isFile)
            val journal = ScanHistoryJournal(File(blocker, "events.bin"))
            journal.enqueue(UUID.randomUUID(), 1, 10L, HistoricalVerdict.WARNING)
            val issue = withContext(Dispatchers.IO) {
                withTimeout(10_000) {
                    journal.issue.first { it is ScanHistoryJournal.Issue.Failed }
                }
            } as ScanHistoryJournal.Issue.Failed
            assertEquals(ScanHistoryFailureKind.CREATE_DIRECTORY, issue.reason.kind)
            assertNull(issue.reason.rawDetail)
            assertEquals(0L, journal.counts.value.coloredTotal)
        } finally {
            folder.deleteRecursively()
        }
    }
}
