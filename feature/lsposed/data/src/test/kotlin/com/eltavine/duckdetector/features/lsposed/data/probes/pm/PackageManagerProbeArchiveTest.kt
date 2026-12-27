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

package com.eltavine.duckdetector.features.lsposed.data.probes.pm

import java.io.File
import java.io.IOException
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class PackageManagerProbeArchiveTest {

    private val workspace = File(
        System.getProperty("java.io.tmpdir"),
        "lsposed-pm-archive-${UUID.randomUUID()}",
    ).apply { mkdirs() }

    private fun writeBaseZip(file: File, includeManifest: Boolean) {
        ZipOutputStream(file.outputStream().buffered()).use { zip ->
            if (includeManifest) {
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write("<manifest package=\"test\" />".toByteArray())
                zip.closeEntry()
            }
            zip.putNextEntry(ZipEntry("classes.dex"))
            zip.write(byteArrayOf(1, 2, 3))
            zip.closeEntry()
            zip.finish()
        }
    }

    @Test
    fun `archive keeps only the base manifest bytes`() {
        val base = File(workspace, "base.apk")
        val target = File(workspace, "probe.apk")
        writeBaseZip(base, includeManifest = true)
        PackageManagerProbeArchive.writeManifestOnly(base, target)
        ZipFile(target).use { zip ->
            assertEquals(listOf("AndroidManifest.xml"), zip.entries().asSequence().map { it.name }.toList())
            val bytes = zip.getInputStream(zip.getEntry("AndroidManifest.xml")).use { it.readBytes() }
            assertArrayEquals("<manifest package=\"test\" />".toByteArray(), bytes)
        }
        assertTrue(target.length() > 0)
    }

    @Test
    fun `missing manifest fails with an explicit reason`() {
        val base = File(workspace, "no-manifest.apk")
        val target = File(workspace, "probe.apk")
        writeBaseZip(base, includeManifest = false)
        val error = assertThrows(IOException::class.java) {
            PackageManagerProbeArchive.writeManifestOnly(base, target)
        }
        assertTrue(error.message.orEmpty().contains("AndroidManifest.xml"))
    }

    @Test
    fun `invalid base zip fails with IOException`() {
        val base = File(workspace, "invalid.apk").apply { writeText("not a zip") }
        val target = File(workspace, "probe.apk")
        assertThrows(IOException::class.java) {
            PackageManagerProbeArchive.writeManifestOnly(base, target)
        }
    }
}
