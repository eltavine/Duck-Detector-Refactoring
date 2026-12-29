package com.eltavine.duckdetector.features.nativeroot.ui.copy

import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import java.io.File
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Runtime diagnostics are emitted by Android probes that cannot all run on the JVM.
 * This guard proves every runtime resource has a production producer reference and
 * both locale files, complementing the executable mappings in the data tests.
 */
class NativeRootRuntimeCopyReachabilityTest {
    @Test
    fun everyRuntimeCopyKeyIsProducedAndHasBothLocaleResources() {
        val en = runtimeKeys(File("src/main/res/values/nativeroot_runtime_copy.xml"))
        val zh = runtimeKeys(File("src/main/res/values-zh-rCN/nativeroot_runtime_copy.xml"))
        assertEquals(92, en.size)
        assertEquals(en, zh)

        val roots = listOf(
            "../data/src/main/kotlin", "../presentation/src/main/kotlin",
            "../domain/src/main/kotlin", "src/main/kotlin",
        ).map(::File)
        roots.forEach { assertTrue("missing source root $it", it.isDirectory) }
        val definitions = setOf("NativeRootCopyId.kt", "NativeRootCopyCatalog.kt")
        val source = roots.flatMap { root ->
            root.walkTopDown().filter { it.isFile && it.extension == "kt" && it.name !in definitions }
        }.joinToString("\n") { it.readText() }
        val unresolved = en.filter { key ->
            !Regex("""NativeRootCopyId\.$key\b""").containsMatchIn(source)
        }
        assertEquals(emptyList<String>(), unresolved)
    }

    private fun runtimeKeys(file: File): Set<String> {
        assertTrue("missing resource file $file", file.isFile)
        return Regex("""<string name="nativeroot_copy_([a-z0-9_]+)">""")
            .findAll(file.readText())
            .map { it.groupValues[1].uppercase(Locale.ROOT) }
            .toSet()
    }
}
