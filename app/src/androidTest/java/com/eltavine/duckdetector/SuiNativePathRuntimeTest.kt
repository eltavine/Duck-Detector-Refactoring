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

package com.eltavine.duckdetector

import android.os.Process
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class SuiNativePathRuntimeTest {
    @Test fun suiNativePathMetadataAndNegativeControl() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertTrue(Process.myUid() >= 10000)
        assertTrue(File("/proc/self/attr/current").readText().startsWith("u:r:untrusted_app"))
        val dir = File(context.cacheDir, "duck-sui-native-control")
        check(dir.mkdir() || dir.isDirectory)
        val existing = File(dir, "neutral.dex")
        val missing = File(dir, "never-created")
        check(!missing.exists())
        existing.writeBytes(byteArrayOf(0x64, 0x65, 0x78, 0x0a, 0x00))
        try {
            val bridge = Class.forName("com.eltavine.duckdetector.features.sui.data.repository.NativePathProbe")
            val instance = bridge.getField("INSTANCE").get(null)
            val method = bridge.getMethod("sample", String::class.java)
            val positive = requireNotNull(method.invoke(instance, existing.absolutePath))
            val negative = requireNotNull(method.invoke(instance, missing.absolutePath))
            fun field(sample: Any, name: String): Any? = sample.javaClass.getMethod(name).invoke(sample)
            assertEquals(0, field(positive, "getStatErr"))
            assertEquals(0, field(positive, "getLstatErr"))
            assertEquals(0, field(positive, "getOpenErr"))
            assertEquals(Process.myUid(), field(positive, "getUid"))
            assertEquals(5L, field(positive, "getSize"))
            assertEquals("6465780a", field(positive, "getFirst4"))
            assertEquals(2, field(negative, "getStatErr"))
            assertEquals(2, field(negative, "getLstatErr"))
            assertEquals(2, field(negative, "getOpenErr"))
            Log.i("NativeTestRuntime", "Sui JNI fixture positive=$positive negative=$negative")
        } finally {
            existing.delete()
            dir.delete()
        }
    }
}
