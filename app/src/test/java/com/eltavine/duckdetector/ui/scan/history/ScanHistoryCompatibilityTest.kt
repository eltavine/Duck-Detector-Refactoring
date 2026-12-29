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
import java.nio.ByteBuffer
import java.nio.file.Files
import java.util.UUID
import java.util.zip.CRC32
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanHistoryCompatibilityTest {
    @Test
    fun legacyBytesDecodeAndNewRecordsKeepTheIdenticalPortableFormat() = runTest {
        withJournal { file ->
            val legacyId = UUID.fromString("11223344-5566-7788-99aa-bbccddeeff00")
            val legacy = recordBytes(legacyId, 4, 1_000L, HistoricalVerdict.WARNING.ordinal)
            file.writeBytes(legacy)
            val journal = ScanHistoryJournal(file)
            journal.load()
            assertNull(journal.issue.value)
            assertEquals(1L, journal.counts.value.warning)

            val newId = UUID.fromString("00112233-4455-6677-8899-aabbccddeeff")
            journal.record(newId, 2, 2_000L, HistoricalVerdict.CLEAR)
            val expectedNew = recordBytes(newId, 2, 2_000L, HistoricalVerdict.CLEAR.ordinal)
            assertArrayEquals(legacy + expectedNew, file.readBytes())

            val reopened = ScanHistoryJournal(file)
            reopened.load()
            assertNull(reopened.issue.value)
            assertEquals(1L, reopened.counts.value.warning)
            assertEquals(1L, reopened.counts.value.clear)
            assertEquals(0L, reopened.counts.value.danger)
            assertEquals(0L, reopened.counts.value.inconclusive)
            reopened.record(legacyId, 4, 1_000L, HistoricalVerdict.WARNING)
            assertEquals(2L * RECORD_SIZE, file.length())
        }
    }

    @Test
    fun unknownAndDamagedRecordsAreQuarantinedWhileHealthyLegacyRecordsRemain() = runTest {
        withJournal { file ->
            val warningId = UUID.fromString("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
            val warning = recordBytes(warningId, 1, 10L, HistoricalVerdict.WARNING.ordinal)
            val unknown = recordBytes(
                UUID.fromString("11111111-2222-3333-4444-555555555555"),
                2,
                20L,
                UNKNOWN_VERDICT,
            )
            val damaged = recordBytes(
                UUID.fromString("99999999-8888-7777-6666-555555555555"),
                3,
                30L,
                HistoricalVerdict.CLEAR.ordinal,
            )
            damaged[10] = (damaged[10].toInt() xor 0x7f).toByte()
            val original = warning + unknown + damaged
            file.writeBytes(original)

            val journal = ScanHistoryJournal(file)
            journal.load()
            val recovered = journal.issue.value as ScanHistoryJournal.Issue.Recovered
            assertEquals(2L, recovered.discardedRecords)
            assertTrue(recovered.backupName.startsWith("${file.name}.corrupt-"))
            assertArrayEquals(original, File(file.parentFile, recovered.backupName).readBytes())
            assertArrayEquals(warning, file.readBytes())
            assertEquals(1L, journal.counts.value.warning)
            assertEquals(0L, journal.counts.value.clear)

            val newId = UUID.fromString("abcdefab-cdef-abcd-efab-cdefabcdefab")
            journal.record(newId, 7, 70L, HistoricalVerdict.CLEAR)
            val expectedNew = recordBytes(newId, 7, 70L, HistoricalVerdict.CLEAR.ordinal)
            assertArrayEquals(warning + expectedNew, file.readBytes())
            assertEquals(1L, journal.counts.value.warning)
            assertEquals(1L, journal.counts.value.clear)

            val reopened = ScanHistoryJournal(file)
            reopened.load()
            assertNull(reopened.issue.value)
            assertEquals(1L, reopened.counts.value.warning)
            assertEquals(1L, reopened.counts.value.clear)
        }
    }

    private suspend fun withJournal(test: suspend (File) -> Unit) {
        val folder = Files.createTempDirectory("duck-history-compat").toFile()
        try {
            test(File(folder, "events.bin"))
        } finally {
            folder.deleteRecursively()
        }
    }

    private fun recordBytes(
        runId: UUID,
        session: Int,
        epochMillis: Long,
        verdictOrdinal: Int,
    ): ByteArray {
        val raw = ByteBuffer.allocate(RECORD_SIZE)
            .putInt(MAGIC)
            .putLong(runId.mostSignificantBits)
            .putLong(runId.leastSignificantBits)
            .putInt(session)
            .putLong(epochMillis)
            .put(verdictOrdinal.toByte())
            .array()
        val checksum = CRC32().apply { update(raw, 0, RECORD_SIZE - 4) }.value.toInt()
        ByteBuffer.wrap(raw, RECORD_SIZE - 4, 4).putInt(checksum)
        return raw
    }

    private companion object {
        const val MAGIC = 0x44534831
        const val RECORD_SIZE = 37
        const val UNKNOWN_VERDICT = 99
    }
}
