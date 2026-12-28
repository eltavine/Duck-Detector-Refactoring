// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.dangerousapps.data.probes

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.os.UserManager
import android.provider.Settings

internal interface OplusDebugPackagePlatform {
    val caller: String
    fun isCandidate(): Boolean
    fun setting(): String?
    fun installedPackages(): Set<String>
    fun visible(packageName: String): Boolean
    fun singleVisibleProfile(): Boolean
}

internal fun isOplusCandidate(brand: String, manufacturer: String): Boolean =
    listOf(brand, manufacturer).any { it.lowercase() in setOf("oppo", "oplus", "oneplus", "realme") }

@Suppress("DEPRECATION") // Zero flags fit the int overloads on every supported API level.
internal class AndroidOplusDebugPackagePlatform(private val context: Context) : OplusDebugPackagePlatform {
    override val caller: String get() = context.packageName

    override fun isCandidate() = isOplusCandidate(Build.BRAND, Build.MANUFACTURER)

    override fun setting(): String? = Settings.Secure.getString(context.contentResolver, "debug_package")

    override fun installedPackages(): Set<String> =
        context.packageManager.getInstalledPackages(0).mapTo(hashSetOf()) {
            check(it.packageName.isNotBlank())
            it.packageName
        }

    override fun visible(packageName: String): Boolean = try {
        val info = context.packageManager.getPackageInfo(packageName, 0)
        check(info.packageName == packageName)
        true
    } catch (_: PackageManager.NameNotFoundException) {
        false
    }

    override fun singleVisibleProfile(): Boolean {
        val users = context.getSystemService(UserManager::class.java) ?: return false
        // getUserProfiles covers associated enabled profiles only. It cannot exclude OEM clones.
        return users.isSystemUser && users.userProfiles.singleOrNull() == Process.myUserHandle()
    }
}
