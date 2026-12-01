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
package com.eltavine.duckdetector.features.tee.data.verification.keystore

import android.os.Build
import android.os.IBinder
import org.lsposed.hiddenapibypass.HiddenApiBypass
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.lang.reflect.Proxy

/**
 * Independent, read-only Keystore1 AIDL get() capture.
 * AndroidKeyStoreSpi may hold a service instance created before the hook.
 * Querying our own Stub.Proxy avoids interpreting a global ServiceManager
 * cache insertion as proof that the actual key retrieval was intercepted.
 */
internal class LegacyKeystore1PrivateBinderClient {
    data class RawReply(
        val attempted: Boolean = false,
        val userRead: Boolean = false,
        val caRead: Boolean = false,
        val user: ByteArray? = null,
        val ca: ByteArray? = null,
        val reason: String? = null,
    ) {
        val coverageComplete: Boolean get() = attempted && userRead && caRead
    }

    fun lookupBinder(): IBinder? = runCatching {
        if (Build.VERSION.SDK_INT >= 28) {
            runCatching { HiddenApiBypass.addHiddenApiExemptions("") }
        }
        val serviceManager = Class.forName("android.os.ServiceManager")
        val getService = serviceManager.getMethod("getService", String::class.java)
        getService.invoke(null, "android.security.keystore") as? IBinder
    }.getOrNull()

    internal fun selectGetMethod(type: Class<*>): Method? = type.methods.firstOrNull { method ->
        method.name == "get" &&
            method.parameterTypes.size in 1..2 &&
            method.parameterTypes[0] == String::class.java &&
            (method.parameterTypes.size == 1 ||
                method.parameterTypes[1] == Int::class.javaPrimitiveType) &&
            method.returnType == ByteArray::class.java
    }

    fun inspect(alias: String, rawBinder: IBinder?): RawReply {
        if (Build.VERSION.SDK_INT !in 23..30) {
            return RawReply(reason = "Keystore1 applies to Android 6-11 only.")
        }
        return runCatching {
            if (Build.VERSION.SDK_INT >= 28) {
                runCatching { HiddenApiBypass.addHiddenApiExemptions("") }
            }
            // Never silently read through the process-global hook we installed
            // after lookup. A missing raw Binder means independent coverage
            // is unavailable, regardless of any global cache entry.
            val binder = rawBinder ?: return RawReply(reason = "Pre-hook Keystore1 binder unavailable.")
            if (Proxy.isProxyClass(binder.javaClass)) {
                return RawReply(reason = "Pre-hook Keystore1 binder is already a Java proxy.")
            }
            val interfaceName = listOf(
                "android.security.keystore.IKeystoreService",
                "android.security.IKeystoreService",
            ).firstOrNull { name -> runCatching { Class.forName(name) }.isSuccess }
                ?: return RawReply(reason = "Keystore1 AIDL interface unavailable.")
            val stub = Class.forName(interfaceName + "$" + "Stub" + "$" + "Proxy")
            val constructor = stub.getDeclaredConstructor(IBinder::class.java).apply { isAccessible = true }
            val service = constructor.newInstance(binder)
            val get = selectGetMethod(stub)
                ?: return RawReply(reason = "Unsupported Keystore1.get ABI.")
            fun query(name: String): Result<ByteArray?> = runCatching {
                // AndroidKeyStoreSpi's mUid defaults to KeyStore.UID_SELF (-1).
                // It does NOT pass Process.myUid(). Older AIDL has get(name);
                // newer AIDL uses get(name, uid).
                val value = if (get.parameterCount == 1) get.invoke(service, name)
                            else get.invoke(service, name, -1)
                (value as? ByteArray)?.copyOf()
            }.recoverCatching { throwable ->
                if (throwable is InvocationTargetException) throw throwable.targetException
                throw throwable
            }
            val user = query("USRCERT_" + alias)
            val ca = query("CACERT_" + alias)
            RawReply(
                attempted = true,
                userRead = user.isSuccess,
                caRead = ca.isSuccess,
                user = user.getOrNull(),
                ca = ca.getOrNull(),
                reason = listOfNotNull(user.exceptionOrNull()?.javaClass?.simpleName,
                    ca.exceptionOrNull()?.javaClass?.simpleName).joinToString("; ").ifEmpty { null },
            )
        }.getOrElse { RawReply(reason = it.javaClass.simpleName) }
    }
}
