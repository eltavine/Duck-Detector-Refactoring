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
import java.lang.reflect.Field
import java.lang.reflect.InvocationHandler
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import java.util.concurrent.ConcurrentHashMap

object KeystoreBinderCaptureHook {

    private enum class HookTarget { NONE, KEYSTORE2, KEYSTORE1 }

    private const val KEYSTORE2_SERVICE_NAME = "android.system.keystore2.IKeystoreService/default"
    private const val KEYSTORE2_INTERFACE = "android.system.keystore2.IKeystoreService"
    private const val KEYSTORE2_SECURITY_LEVEL = "android.system.keystore2.IKeystoreSecurityLevel"
    private const val LEGACY_SERVICE_NAME = "android.security.keystore"

    internal data class CertificateReply(
        val leaf: ByteArray?, val chain: ByteArray?,
        val leafRead: Boolean = true, val chainRead: Boolean = true,
    )
    private val generateReplies = ConcurrentHashMap<String, CertificateReply>()
    private val entryReplies = ConcurrentHashMap<String, CertificateReply>()
    internal data class LegacyReply(val bytes: ByteArray?)
    private val legacyGetByName = ConcurrentHashMap<String, LegacyReply>()

    private val lock = Any()

    @Volatile
    private var hookInstalled = false

    private var hookTarget = HookTarget.NONE

    private var originalKeystore2CacheValue: IBinder? = null
    private var unhookedKeystore2Binder: IBinder? = null
    private var originalKeystore2CachePresent = false
    private var keystore2CacheTouched = false
    private var legacyCacheTouched = false
    private var originalLegacyCacheValue: IBinder? = null
    private var originalLegacyCachePresent = false

    fun installHook(): Boolean = synchronized(lock) {
        resetCaptures()
        restoreLocked()
        ensureHiddenApiAccess()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && installKeystore2HookLocked()) {
            hookInstalled = true
            hookTarget = HookTarget.KEYSTORE2
            return@synchronized true
        }

        if (installLegacyHookLocked()) {
            hookInstalled = true
            hookTarget = HookTarget.KEYSTORE1
            return@synchronized true
        }

        false
    }

    fun restore() = synchronized(lock) {
        restoreLocked()
    }

    fun isHookInstalled(): Boolean = hookInstalled

    /** A successful Keystore1 fallback does not intercept Keystore2 getKeyEntry/generateKey. */
    fun isKeystore2HookInstalled(): Boolean = hookInstalled && hookTarget == HookTarget.KEYSTORE2

    // Only the remote fetched after evicting the old cache, never our capture proxy.
    internal fun unhookedKeystore2Remote(): IBinder? = synchronized(lock) {
        unhookedKeystore2Binder
    }

    internal fun generateReply(alias: String): CertificateReply? = generateReplies[alias]
    internal fun entryReply(alias: String): CertificateReply? = entryReplies[alias]
    internal fun clearEntryReply(alias: String) { entryReplies.remove(alias) }
    fun getGenerateKeyLeafCertificate(alias: String): ByteArray? = generateReply(alias)?.leaf
    fun getGenerateKeyCertificateChainBlob(alias: String): ByteArray? = generateReply(alias)?.chain
    fun getKeyEntryLeafCertificate(alias: String): ByteArray? = entryReply(alias)?.leaf
    fun getKeyEntryCertificateChainBlob(alias: String): ByteArray? = entryReply(alias)?.chain

    fun getLegacyKeystoreBlob(name: String): ByteArray? = legacyGetByName[name]?.bytes
    internal fun legacyReply(name: String): LegacyReply? = legacyGetByName[name]

    fun resetCaptures() {
        generateReplies.clear()
        entryReplies.clear()
        legacyGetByName.clear()
    }

    private fun installKeystore2HookLocked(): Boolean {
        return runCatching {
            val serviceManager = Class.forName("android.os.ServiceManager")
            val cache = getServiceManagerCache(serviceManager)
            val getService = serviceManager.getMethod("getService", String::class.java)
            // NativeTest evicts the cached entry before obtaining the real remote Binder.
            // Do not wrap a pre-existing proxy and mistake it for a fresh capture hook.
            originalKeystore2CachePresent = cache.containsKey(KEYSTORE2_SERVICE_NAME)
            originalKeystore2CacheValue = cache.remove(KEYSTORE2_SERVICE_NAME)
            keystore2CacheTouched = true
            val rawBinder = getService.invoke(null, KEYSTORE2_SERVICE_NAME) as? IBinder
                ?: return@runCatching false

            val serviceInterface = Class.forName(KEYSTORE2_INTERFACE)
            val proxyClass = Class.forName("${KEYSTORE2_INTERFACE}\$Stub\$Proxy")
            val constructor = proxyClass.getDeclaredConstructor(IBinder::class.java).apply {
                isAccessible = true
            }
            val realService = constructor.newInstance(rawBinder)
            val proxyService = Proxy.newProxyInstance(
                serviceInterface.classLoader ?: ClassLoader.getSystemClassLoader(),
                arrayOf(serviceInterface),
                Keystore2InvocationHandler(realService),
            )
            val proxyBinder = Proxy.newProxyInstance(
                IBinder::class.java.classLoader ?: ClassLoader.getSystemClassLoader(),
                arrayOf(IBinder::class.java),
                BinderProxyHandler(rawBinder, proxyService, KEYSTORE2_INTERFACE),
            ) as IBinder
            cache[KEYSTORE2_SERVICE_NAME] = proxyBinder
            unhookedKeystore2Binder = rawBinder
            true
        }.getOrDefault(false).also { installed ->
            if (!installed) restoreKeystore2CacheLocked()
        }
    }

    private fun installLegacyHookLocked(): Boolean {
        return runCatching {
            val serviceManager = Class.forName("android.os.ServiceManager")
            val cache = getServiceManagerCache(serviceManager)
            val getService = serviceManager.getMethod("getService", String::class.java)
            // NativeTest first evicts sCache so that getService() fetches
            // the real remote Binder, rather than a stale/previous proxy.
            // Remember the *exact* old cache state for restoration.
            originalLegacyCachePresent = cache.containsKey(LEGACY_SERVICE_NAME)
            originalLegacyCacheValue = cache.remove(LEGACY_SERVICE_NAME)
            legacyCacheTouched = true
            val rawBinder = getService.invoke(null, LEGACY_SERVICE_NAME) as? IBinder
                ?: return@runCatching false

            val interfaceName = resolveLegacyInterfaceName()
            val serviceInterface = Class.forName(interfaceName)
            val proxyClass = Class.forName("$interfaceName\$Stub\$Proxy")
            val constructor = proxyClass.getDeclaredConstructor(IBinder::class.java).apply {
                isAccessible = true
            }
            val realService = constructor.newInstance(rawBinder)
            val proxyService = Proxy.newProxyInstance(
                serviceInterface.classLoader ?: ClassLoader.getSystemClassLoader(),
                arrayOf(serviceInterface),
                LegacyKeystoreInvocationHandler(realService),
            )
            val proxyBinder = Proxy.newProxyInstance(
                IBinder::class.java.classLoader ?: ClassLoader.getSystemClassLoader(),
                arrayOf(IBinder::class.java),
                BinderProxyHandler(rawBinder, proxyService, interfaceName),
            ) as IBinder
            cache[LEGACY_SERVICE_NAME] = proxyBinder
            true
        }.getOrDefault(false).also { installed ->
            if (!installed) restoreLegacyCacheLocked()
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun getServiceManagerCache(serviceManagerClass: Class<*>): MutableMap<String, IBinder> {
        val cacheField = serviceManagerClass.getDeclaredField("sCache").apply { isAccessible = true }
        return cacheField.get(null) as MutableMap<String, IBinder>
    }

    private fun resolveLegacyInterfaceName(): String {
        return runCatching {
            Class.forName("android.security.keystore.IKeystoreService")
            "android.security.keystore.IKeystoreService"
        }.getOrDefault("android.security.IKeystoreService")
    }

    private fun restoreLegacyCacheLocked() {
        if (!legacyCacheTouched) return
        runCatching {
            val serviceManager = Class.forName("android.os.ServiceManager")
            val cache = getServiceManagerCache(serviceManager)
            if (originalLegacyCachePresent && originalLegacyCacheValue != null) {
                cache[LEGACY_SERVICE_NAME] = originalLegacyCacheValue!!
            } else {
                cache.remove(LEGACY_SERVICE_NAME)
            }
        }
        originalLegacyCacheValue = null
        originalLegacyCachePresent = false
        legacyCacheTouched = false
    }

    private fun restoreKeystore2CacheLocked() {
        if (!keystore2CacheTouched) return
        runCatching {
            val serviceManager = Class.forName("android.os.ServiceManager")
            val cache = getServiceManagerCache(serviceManager)
            if (originalKeystore2CachePresent && originalKeystore2CacheValue != null) {
                cache[KEYSTORE2_SERVICE_NAME] = originalKeystore2CacheValue!!
            } else {
                cache.remove(KEYSTORE2_SERVICE_NAME)
            }
        }
        originalKeystore2CacheValue = null
        unhookedKeystore2Binder = null
        originalKeystore2CachePresent = false
        keystore2CacheTouched = false
    }

    private fun restoreLocked() {
        restoreKeystore2CacheLocked()
        restoreLegacyCacheLocked()
        hookInstalled = false
        hookTarget = HookTarget.NONE
    }

    private fun ensureHiddenApiAccess() {
        runCatching { HiddenApiBypass.addHiddenApiExemptions("") }
    }

    private class Keystore2InvocationHandler(
        private val realService: Any,
    ) : InvocationHandler {
        override fun invoke(proxy: Any?, method: Method, args: Array<out Any?>?): Any? {
            val result = invokeTarget(realService, method, args)
            return when (method.name) {
                "getSecurityLevel" -> result?.let(::wrapKeystore2SecurityLevelIfPossible) ?: result
                "getKeyEntry" -> {
                    val alias = tryExtractAlias(args, 0)
                    alias?.let { captureGetKeyEntry(it, result) }
                    result
                }

                "generateKey" -> {
                    val alias = tryExtractAlias(args, 0)
                    alias?.let { captureGenerateKey(it, result) }
                    result
                }

                else -> result
            }
        }
    }

    private class KeyMintSecurityLevelInvocationHandler(
        private val realService: Any,
    ) : InvocationHandler {
        override fun invoke(proxy: Any?, method: Method, args: Array<out Any?>?): Any? {
            val result = invokeTarget(realService, method, args)
            if (method.name == "generateKey") {
                tryExtractAlias(args, 0)?.let { alias ->
                    captureGenerateKey(alias, result)
                }
            }
            return result
        }
    }

    private class LegacyKeystoreInvocationHandler(
        private val realService: Any,
    ) : InvocationHandler {
        override fun invoke(proxy: Any?, method: Method, args: Array<out Any?>?): Any? {
            val result = invokeTarget(realService, method, args)
            if (method.name == "get" && args?.getOrNull(0) is String) {
                val name = args[0] as String
                if (result == null || result is ByteArray) {
                    legacyGetByName[name] = LegacyReply((result as ByteArray?)?.copyOf())
                } else legacyGetByName.remove(name)
            }
            return result
        }
    }

    private class BinderProxyHandler(
        private val realBinder: IBinder,
        private val proxyService: Any,
        private val interfaceDescriptor: String,
    ) : InvocationHandler {
        override fun invoke(proxy: Any?, method: Method, args: Array<out Any?>?): Any? {
            return when (method.name) {
                "queryLocalInterface" -> proxyService
                "getInterfaceDescriptor" -> interfaceDescriptor
                else -> invokeTarget(realBinder, method, args)
            }
        }
    }

    private fun wrapKeystore2SecurityLevelIfPossible(securityLevel: Any): Any? {
        return runCatching {
            val securityLevelInterface = Class.forName(KEYSTORE2_SECURITY_LEVEL)
            if (!securityLevelInterface.isInstance(securityLevel)) {
                return null
            }
            Proxy.newProxyInstance(
                securityLevelInterface.classLoader ?: ClassLoader.getSystemClassLoader(),
                arrayOf(securityLevelInterface),
                KeyMintSecurityLevelInvocationHandler(securityLevel),
            )
        }.getOrNull()
    }

    internal fun readEntryReply(response: Any?): CertificateReply? =
        tryGetFieldValue(response, "metadata")?.let(::readCertificateReply)

    private fun readCertificateReply(metadata: Any): CertificateReply {
        fun read(name: String): Result<ByteArray?> = runCatching {
            val field = findField(metadata.javaClass, name)
            field.isAccessible = true
            (field.get(metadata) as ByteArray?)?.copyOf()
        }
        val leaf = read("certificate")
        val chain = read("certificateChain")
        return CertificateReply(leaf.getOrNull(), chain.getOrNull(), leaf.isSuccess, chain.isSuccess)
    }

    private fun captureGenerateKey(alias: String, result: Any?) {
        if (result != null) generateReplies[alias] = readCertificateReply(result)
        else generateReplies.remove(alias)
    }

    private fun captureGetKeyEntry(alias: String, result: Any?) {
        val reply = readEntryReply(result)
        if (reply != null) entryReplies[alias] = reply else entryReplies.remove(alias)
    }

    private fun tryExtractAlias(args: Array<out Any?>?, index: Int): String? {
        val descriptor = args?.getOrNull(index) ?: return null
        return tryGetFieldValue(descriptor, "alias") as? String
    }

    private fun tryGetByteArrayField(target: Any?, fieldName: String): ByteArray? {
        return tryGetFieldValue(target, fieldName) as? ByteArray
    }

    private fun tryGetFieldValue(target: Any?, fieldName: String): Any? {
        if (target == null) {
            return null
        }
        return readField(target.javaClass, target, fieldName)
    }

    private fun readField(type: Class<*>, target: Any, fieldName: String): Any? {
        return runCatching {
            val field = findField(type, fieldName)
            field.isAccessible = true
            field.get(target)
        }.getOrNull()
    }

    private fun findField(type: Class<*>, fieldName: String): Field {
        var current: Class<*>? = type
        while (current != null) {
            runCatching { return current.getDeclaredField(fieldName) }
            current = current.superclass
        }
        throw NoSuchFieldException(fieldName)
    }

    private fun invokeTarget(target: Any, method: Method, args: Array<out Any?>?): Any? {
        return try {
            method.invoke(target, *(args ?: emptyArray()))
        } catch (throwable: InvocationTargetException) {
            throw throwable.cause ?: throwable
        }
    }
}
