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

package com.eltavine.duckdetector.core.scan.integrity

import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.report.DetectorReport
import com.eltavine.duckdetector.core.report.ReportBlock
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.security.MessageDigest

/**
 * Pure-JVM SHA-256 digest over [DetectorReport] using deterministic length-prefixed big-endian
 * binary encoding and stable severity codes (zero reflection, independent of enum ordinals).
 */
public object CanonicalReportDigest {
    private const val FORMAT_VERSION: Int = 1
    private const val BLOCK_ROWS: Int = 1
    private const val BLOCK_BULLETS: Int = 2
    private const val BLOCK_VERBATIM: Int = 3

    public fun sha256(report: DetectorReport, excludeBlock: ReportBlock? = null): ByteArray {
        val buffer = ByteArrayOutputStream()
        DataOutputStream(buffer).use { out ->
            out.writeByte(FORMAT_VERSION)
            out.writeLengthPrefixed(report.title)
            out.writeLengthPrefixed(report.verdict)
            out.writeByte(severityByte(report.severity))

            out.writeInt(report.quickFacts.size)
            for (fact in report.quickFacts) {
                out.writeLengthPrefixed(fact.label)
                out.writeLengthPrefixed(fact.value)
            }

            val blocks = if (excludeBlock == null) {
                report.blocks
            } else {
                report.blocks.filterNot { it === excludeBlock }
            }
            out.writeInt(blocks.size)
            for (block in blocks) {
                when (block) {
                    is ReportBlock.Rows -> {
                        out.writeByte(BLOCK_ROWS)
                        out.writeLengthPrefixed(block.title)
                        out.writeInt(block.rows.size)
                        for (row in block.rows) {
                            out.writeLengthPrefixed(row.label)
                            out.writeLengthPrefixed(row.value)
                            out.writeNullableLengthPrefixed(row.detail)
                        }
                    }

                    is ReportBlock.Bullets -> {
                        out.writeByte(BLOCK_BULLETS)
                        out.writeLengthPrefixed(block.title)
                        out.writeInt(block.items.size)
                        for (item in block.items) {
                            out.writeLengthPrefixed(item)
                        }
                    }

                    is ReportBlock.Verbatim -> {
                        out.writeByte(BLOCK_VERBATIM)
                        out.writeLengthPrefixed(block.title)
                        out.writeInt(block.lines.size)
                        for (line in block.lines) {
                            out.writeLengthPrefixed(line)
                        }
                    }
                }
            }
        }
        return MessageDigest.getInstance("SHA-256").digest(buffer.toByteArray())
    }

    private fun severityByte(severity: DetectionSeverity): Int = when (severity) {
        DetectionSeverity.INFO -> 1
        DetectionSeverity.ALL_CLEAR -> 3
        DetectionSeverity.WARNING -> 4
        DetectionSeverity.DANGER -> 5
    }

    private fun DataOutputStream.writeLengthPrefixed(value: String) {
        val bytes = value.toByteArray(Charsets.UTF_8)
        writeInt(bytes.size)
        write(bytes)
    }

    private fun DataOutputStream.writeNullableLengthPrefixed(value: String?) {
        if (value == null) {
            writeInt(-1)
            return
        }
        writeLengthPrefixed(value)
    }
}
