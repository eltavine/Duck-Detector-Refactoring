package com.eltavine.duckdetector.features.kernelcheck.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.core.ui.detector.CardDetectorFeature
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.KernelCheckCopyKey
import com.eltavine.duckdetector.features.kernelcheck.ui.R
import com.eltavine.duckdetector.features.kernelcheck.ui.detectorFeature
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class KernelCheckCopyCatalogTest {

    @Test
    fun `catalog binds exactly the kernelcheck copy keys once each`() {
        assertEquals(162, KernelCheckCopyKey.entries.size)
        assertEquals(KernelCheckCopyKey.entries.toSet(), KernelCheckCopyCatalog.keys)
        assertEquals(KernelCheckCopyKey.entries.size, KernelCheckCopyCatalog.size)
        assertFalse(KernelCheckCopyCatalog.isEmpty())
    }

    @Test
    fun `only the eight counted templates are plural resources`() {
        val expectedPlurals = setOf(
            KernelCheckCopyKey.SUBTITLE_READY,
            KernelCheckCopyKey.VERDICT_HARD,
            KernelCheckCopyKey.IDENTITY_CONSISTENT,
            KernelCheckCopyKey.READS_AGREE,
            KernelCheckCopyKey.CPU_AGREE,
            KernelCheckCopyKey.ARM64_MISMATCH_VALUE,
            KernelCheckCopyKey.CMDLINE_HITS_VALUE,
            KernelCheckCopyKey.DETAIL_CVE_PATCHED,
        )
        assertEquals(8, expectedPlurals.size)
        assertEquals(
            expectedPlurals,
            KernelCheckCopyKey.entries.filter { KernelCheckCopyCatalog[it] is CopyEntry.Plural }.toSet(),
        )
    }

    @Test
    fun `every key binds a non blank distinct resource of the matching type`() {
        val ids = mutableSetOf<Int>()
        for (key in KernelCheckCopyKey.entries) {
            val entry = KernelCheckCopyCatalog[key]
            assertNotNull("Missing catalog entry for $key", entry)
            val name = resourceName(key)
            if (key in PLURAL_KEYS) {
                assertTrue("$key must bind a plural resource", entry is CopyEntry.Plural)
                val id = (entry as CopyEntry.Plural).resourceId
                assertTrue("$name must have a nonzero resource id", id != 0)
                ids += id
            } else {
                assertTrue("$key must bind a string resource", entry is CopyEntry.Text)
                val id = (entry as CopyEntry.Text).resourceId
                assertTrue("$name must have a nonzero resource id", id != 0)
                ids += id
            }
        }
        assertEquals(162, ids.size)
        assertEquals(KernelCheckCopyKey.entries.size, ids.size)
    }

    @Test
    fun `catalog lookup ignores null and foreign keys`() {
        val rebuilt = AndroidCopyCatalog.from(KernelCheckCopyKey.entries.toSet()) { key ->
            KernelCheckCopyCatalog[key]!!
        }
        assertEquals(KernelCheckCopyCatalog.size, rebuilt.size)
        KernelCheckCopyKey.entries.forEach { key ->
            assertEquals(KernelCheckCopyCatalog[key], rebuilt[key])
        }
        assertNull(rebuilt[ForeignKey.FOREIGN])
    }

    @Test
    fun `feature binds the catalog and the card resolves every string through its owned copy`() {
        val feature = detectorFeature as CardDetectorFeature<*, *>
        assertSame(KernelCheckCopyCatalog, feature.copyCatalog)
        assertEquals(KernelCheckCopyCatalog.size, feature.copyCatalog.size)

        val card = source("feature/kernelcheck/ui/src/main/kotlin/com/eltavine/duckdetector/features/kernelcheck/ui/card/KernelCheckDetectorCard.kt")
        val featureSource = source("feature/kernelcheck/ui/src/main/kotlin/com/eltavine/duckdetector/features/kernelcheck/ui/KernelCheckDetectorFeature.kt")
        assertFalse("The card must not install the legacy detector copy scope", card.contains("DetectorCopyScope"))
        assertTrue(card.contains("model.copy"))
        assertFalse("The card must not call stringResource directly", Regex("""stringResource\s*\(""").containsMatchIn(card))
        assertFalse("The card must not read Android resources directly", Regex("""\bR\.(string|plurals)\.""").containsMatchIn(card))
        assertFalse("The card must not use the legacy dictionary", card.contains("detector_copy_"))
        assertTrue(featureSource.contains("copyCatalog = KernelCheckCopyCatalog"))
    }

    @Test
    fun `kernelcheck production sources no longer reference the legacy kernel dictionary`() {
        val production = File(root(), "feature/kernelcheck").walkTopDown()
            .filter { file ->
                file.isFile && file.extension == "kt" &&
                    "${File.separator}src${File.separator}main${File.separator}" in file.path
            }
            .toList()
        assertTrue("Expected to inspect kernelcheck production sources", production.size > 10)
        for (file in production) {
            val text = file.readText()
            assertFalse("${file.name} still references detector_copy_", text.contains("detector_copy_"))
            assertFalse("${file.name} still calls localizeDetectorCopy", text.contains("localizeDetectorCopy"))
        }
    }

    private fun resourceName(key: KernelCheckCopyKey): String = when (key) {
        KernelCheckCopyKey.SECTION_IDENTITY -> "kernelcheck_section_identity"
        KernelCheckCopyKey.SECTION_ANOMALIES -> "kernelcheck_section_anomalies"
        KernelCheckCopyKey.SECTION_BEHAVIOR -> "kernelcheck_section_behavior"
        KernelCheckCopyKey.SECTION_IMPACT -> "kernelcheck_section_impact"
        KernelCheckCopyKey.SECTION_METHODS -> "kernelcheck_section_detection_methods"
        KernelCheckCopyKey.SECTION_SCAN -> "kernelcheck_section_scan_summary"
        else -> "kernelcheck_copy_${key.name.lowercase()}"
    }

    private fun source(relativePath: String): String = File(root(), relativePath).readText()

    private fun root(): File {
        var directory: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val visited = mutableSetOf<File>()
        while (directory != null && visited.add(directory)) {
            if (File(directory, "feature/kernelcheck/ui").isDirectory) return directory
            directory = directory.parentFile
        }
        error("Cannot locate repository root from ${System.getProperty("user.dir")}")
    }

    private enum class ForeignKey : CopyKey {
        FOREIGN,
    }

    private companion object {
        val PLURAL_KEYS = setOf(
            KernelCheckCopyKey.SUBTITLE_READY,
            KernelCheckCopyKey.VERDICT_HARD,
            KernelCheckCopyKey.IDENTITY_CONSISTENT,
            KernelCheckCopyKey.READS_AGREE,
            KernelCheckCopyKey.CPU_AGREE,
            KernelCheckCopyKey.ARM64_MISMATCH_VALUE,
            KernelCheckCopyKey.CMDLINE_HITS_VALUE,
            KernelCheckCopyKey.DETAIL_CVE_PATCHED,
        )
    }
}
