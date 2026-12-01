package com.eltavine.duckdetector

import android.os.Process
import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PropertyAreaParityRuntimeTest {
    @Test fun actualAppPropertyAreas() {
        val domain = File("/proc/self/attr/current").readText().trimEnd('\u0000', '\n')
        assertTrue("uid=${Process.myUid()} domain=$domain", Process.myUid() >= 10000 && domain.startsWith("u:r:untrusted_app"))
        val properties = listOf("ro.build.version.sdk", "ro.product.manufacturer", "ro.product.model", "ro.build.type", "ro.debuggable", "ro.secure")
        val clazz = Class.forName("com.eltavine.duckdetector.capability.systemproperties.data.SystemPropertiesNativeBridge")
        val bridge = clazz.getConstructor().newInstance()
        val snapshot = clazz.getMethod("collectSnapshot", Collection::class.java).invoke(bridge, properties)!!
        fun get(name: String) = snapshot.javaClass.getMethod(name).invoke(snapshot)
        val contexts = get("getPropAreaContextCount") as Int
        val failures = get("getPropAreaParseFailures") as Int
        val reads = get("getRawPropertyReads") as List<*>
        Log.i("PropertyAreaParity", "uid=${Process.myUid()} domain=$domain contexts=$contexts failures=$failures holes=${get("getPropAreaHoleCount")} findings=${get("getPropAreaFindings")} mapped=$reads")
        assertTrue("No readable property areas", contexts > 0)
        assertTrue("No mapped value comparisons", reads.isNotEmpty())
        val romClass = Class.forName("com.eltavine.duckdetector.features.customrom.data.native.CustomRomNativeBridge")
        val rom = romClass.getMethod("collectSnapshot").invoke(romClass.getConstructor().newInstance())!!
        fun romGet(name: String) = rom.javaClass.getMethod(name).invoke(rom)
        Log.i("PropertyAreaParity", "CustomROM contexts=${romGet("getPropertyAreaContextCount")} area=${romGet("getPropertyAreaAnomalyCount")} item=${romGet("getPropertyAreaItemCount")} findings=${romGet("getModificationFindings")}")
        assertTrue("CustomROM has no readable property areas", (romGet("getPropertyAreaContextCount") as Int) > 0)
    }
    @Test fun nativeMemoryAndBinderParity() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        val bridgeClass = Class.forName("com.eltavine.duckdetector.features.memory.data.native.MemoryNativeBridge")
        val bridge = bridgeClass.getConstructor().newInstance()
        val directory = File(app.applicationInfo.sourceDir).parentFile!!.absolutePath
        val snapshot = bridgeClass.getMethod("collectSnapshot", String::class.java, Int::class.javaPrimitiveType)
            .invoke(bridge, directory, Build.VERSION.SDK_INT)!!
        val available = snapshot.javaClass.getMethod("getAvailable").invoke(snapshot) as Boolean
        val findings = snapshot.javaClass.getMethod("getFindings").invoke(snapshot) as List<*>
        val labels = findings.mapNotNull { item ->
            item?.javaClass?.getMethod("getLabel")?.invoke(item) as? String
        }
        val deviceDifferences = findings.filter { item ->
            item?.javaClass?.getMethod("getLabel")?.invoke(item) == "Executable mapping device differs"
        }.mapNotNull { item ->
            item?.javaClass?.getMethod("getDetail")?.invoke(item) as? String
        }
        Log.i("DuckParity", "Memory device differences=" + deviceDifferences.take(16))
        Log.i("DuckParity", "Memory API=" + Build.VERSION.SDK_INT +
            " available=" + available + " findings=" + findings.size +
            " firstLabels=" + labels.take(12))
        assertTrue("Native memory scan not available", available)

        for (name in listOf("LegacySystemServerProbe", "LegacyBinderTimingProbe")) {
            val outcome = runCatching {
                val clazz = Class.forName(
                    "com.eltavine.duckdetector.features.lsposed.data.probes." + name)
                val singleton = clazz.getField("INSTANCE").get(null)
                val method = clazz.declaredMethods.first { it.name == "run" }
                val result = if (method.parameterTypes.isEmpty()) method.invoke(singleton)
                    else method.invoke(singleton, app)
                val summary = result!!.javaClass.getMethod("getSummary").invoke(result)
                val detail = result.javaClass.getMethod("getDetail").invoke(result)
                val level = result.javaClass.getMethod("getOutcome").invoke(result)
                "outcome=" + level + " summary=" + summary + " detail=" + detail
            }.getOrElse { "unavailable: " + it.javaClass.simpleName + " " + it.message }
            Log.i("DuckParity", name + " " + outcome)
        }
    }

}
