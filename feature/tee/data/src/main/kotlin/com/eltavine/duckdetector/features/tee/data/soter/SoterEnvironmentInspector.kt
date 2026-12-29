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

package com.eltavine.duckdetector.features.tee.data.soter

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.os.Build
import java.util.Locale

internal data class SoterEnvironmentSnapshot(
    val supportExpected: Boolean = false,
    val simplifiedChineseLocale: Boolean = false,
    val servicePackageVisible: Boolean = true,
    val biometricAuthenticationAvailable: Boolean = false,
) {
    val abnormalEnvironment: Boolean
        get() = supportExpected &&
            simplifiedChineseLocale &&
            !servicePackageVisible &&
            !biometricAuthenticationAvailable
}

internal fun interface SoterEnvironmentInspector {
    fun inspect(): SoterEnvironmentSnapshot
}

internal class AndroidSoterEnvironmentInspector(
    context: Context,
    private val supportCatalog: SoterSupportCatalog = SoterSupportCatalog(),
    private val localeProvider: SoterLocaleProvider = soterLocaleProvider(context),
) : SoterEnvironmentInspector {

    private val appContext = context.applicationContext

    override fun inspect(): SoterEnvironmentSnapshot {
        val locale = localeProvider.current()
        return SoterEnvironmentSnapshot(
            supportExpected = supportCatalog.expectsSupport(),
            simplifiedChineseLocale = isSimplifiedChinese(locale),
            servicePackageVisible = isPackageVisible(SOTER_SERVICE_PACKAGE),
            biometricAuthenticationAvailable = isBiometricAuthenticationAvailable(),
        )
    }

    @Suppress("DEPRECATION")
    private fun isBiometricAuthenticationAvailable(): Boolean {
        val biometricManager = appContext.getSystemService(BiometricManager::class.java) ?: return false
        val result = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK)
        } else {
            biometricManager.canAuthenticate()
        }
        return result == BiometricManager.BIOMETRIC_SUCCESS
    }

    @Suppress("DEPRECATION")
    private fun isPackageVisible(packageName: String): Boolean {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                appContext.packageManager.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(0),
                )
            } else {
                appContext.packageManager.getPackageInfo(packageName, 0)
            }
        }.isSuccess
    }

    private fun isSimplifiedChinese(locale: Locale): Boolean {
        if (!locale.language.equals("zh", ignoreCase = true)) {
            return false
        }
        val script = locale.script
        if (script.equals("Hans", ignoreCase = true)) {
            return true
        }
        return script.isBlank() && locale.country.uppercase(Locale.US) in SIMPLIFIED_CHINESE_REGIONS
    }

    private companion object {
        private const val SOTER_SERVICE_PACKAGE = "com.tencent.soter.soterserver"
        private val SIMPLIFIED_CHINESE_REGIONS = setOf("CN", "SG")
    }
}
