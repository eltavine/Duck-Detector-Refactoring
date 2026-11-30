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

package com.eltavine.duckdetector.features.tee.data.verification.strongbox

import android.os.Build
import com.eltavine.duckdetector.core.platform.HiddenServiceManager
import com.eltavine.duckdetector.features.tee.data.verification.keystore.Keystore2PrivateBinderClient
import com.eltavine.duckdetector.features.tee.data.verification.keystore.VintfKeyMintVersionFamily
import com.eltavine.duckdetector.features.tee.data.verification.keystore.VintfKeyMintVersionResult
import com.eltavine.duckdetector.features.tee.data.verification.keystore.describeKeystoreThrowable
import com.eltavine.duckdetector.features.tee.data.verification.keystore.keystoreServiceSpecificErrorCode
import java.lang.reflect.InvocationTargetException

internal fun inspectStrongBoxBinder(
    sdkInt: Int,
    manifest: VintfKeyMintVersionResult,
    advertised: Boolean?,
    readMergedManifest: () -> Boolean?,
    listServices: () -> Result<List<String>> = HiddenServiceManager::listServices,
    querySecurityLevel: () -> Any? = {
        val client = Keystore2PrivateBinderClient()
        val service = checkNotNull(client.getKeystoreService()) { "Keystore2 service interface unavailable" }
        client.resolveSecurityLevelOrThrow(service, Keystore2PrivateBinderClient.SECURITY_LEVEL_STRONGBOX)
    },
): StrongBoxBinderObservation? {
    if (sdkInt < Build.VERSION_CODES.TIRAMISU) return null

    // Android 14 libvintf can omit vendor APEX fragments when the app cannot read the APEX list.
    val checkMergedManifest = sdkInt == Build.VERSION_CODES.TIRAMISU
    val mergedDeclaration = if (checkMergedManifest) readMergedManifest() else null
    val manifestPaths = manifest.strongBoxManifestPaths
    val manifestListsStrongBox = when {
        mergedDeclaration == true || manifestPaths.isNotEmpty() -> true
        mergedDeclaration == false || manifest.unreadablePaths.isEmpty() -> false
        else -> null
    }
    // ServiceManager authorizes listing separately from finding the KeyMint binder.
    val serviceList = listServices()
    val serviceNames = serviceList.getOrNull()
    val listFailure = serviceList.exceptionOrNull()
    // keystore2/src/globals.rs routes HIDL StrongBox through its compatibility service.
    val expectedService = if (manifest.strongBoxHalFamilies == setOf(VintfKeyMintVersionFamily.KEYMASTER_HIDL) &&
        STRONGBOX_KEYMINT_SERVICE !in serviceNames.orEmpty()
    ) {
        KEYMASTER_COMPAT_SERVICE
    } else {
        STRONGBOX_KEYMINT_SERVICE
    }
    val serviceRegistered = serviceNames?.takeIf { it.isNotEmpty() }?.contains(expectedService)

    val declarations = buildList {
        add(
            when (advertised) {
                true -> "PackageManager declares StrongBox"
                false -> "PackageManager does not declare StrongBox"
                null -> "PackageManager declaration could not be read"
            },
        )
        if (checkMergedManifest) {
            add(
                when (mergedDeclaration) {
                    true -> "Merged device VINTF manifest declares StrongBox"
                    false -> "Merged device VINTF manifest does not declare StrongBox"
                    null -> "The merged device VINTF manifest could not be read or parsed."
                },
            )
        }
        if (manifestPaths.isNotEmpty()) {
            val effectiveState = when (mergedDeclaration) {
                true -> ""
                false -> " (instance absent from the merged device manifest)"
                null -> " (effective declaration unverified)"
            }
            add("VINTF XML: ${manifestPaths.joinToString()}$effectiveState")
        } else if (!checkMergedManifest) {
            add("No StrongBox declaration was found in the readable VINTF files.")
        }
        if (manifest.unreadablePaths.isNotEmpty()) {
            add("Unreadable VINTF paths: ${manifest.unreadablePaths.joinToString()}")
        }
        add(
            when {
                serviceRegistered == true -> "ServiceManager lists $expectedService"
                listFailure != null -> "Could not list ServiceManager services (${describeKeystoreThrowable(listFailure)})"
                serviceRegistered == null -> "ServiceManager service list was unavailable"
                else -> "ServiceManager did not list $expectedService"
            },
        )
    }

    val query = runCatching(querySecurityLevel)
    val failure = query.exceptionOrNull()
    val invocationFailure = (failure as? InvocationTargetException)?.targetException
    val hardwareUnavailable = invocationFailure?.let(::keystoreServiceSpecificErrorCode) == HARDWARE_TYPE_UNAVAILABLE
    val interfaceAvailable = query.getOrNull() != null
    val keystoreSupportsStrongBox = when {
        query.isSuccess -> interfaceAvailable
        hardwareUnavailable -> false
        else -> null
    }
    val failed = manifestListsStrongBox == null ||
        manifestListsStrongBox != advertised ||
        manifestListsStrongBox != serviceRegistered ||
        manifestListsStrongBox != keystoreSupportsStrongBox
    val summary = when {
        failed -> "StrongBox support checks did not agree. VINTF=${manifestListsStrongBox ?: "unknown"}, " +
            "PackageManager=${advertised ?: "unknown"}, ServiceManager=${serviceRegistered ?: "unknown"}, " +
            "Keystore2=${keystoreSupportsStrongBox ?: "unknown"}"
        manifestListsStrongBox == true -> "All checks report StrongBox support."
        else -> "All checks report no StrongBox support."
    }
    val queryDetail = when {
        invocationFailure != null -> "getSecurityLevel(STRONGBOX) threw ${describeKeystoreThrowable(invocationFailure)}"
        failure != null -> "Could not call getSecurityLevel(STRONGBOX) (${describeKeystoreThrowable(failure)})"
        interfaceAvailable -> "getSecurityLevel(STRONGBOX) returned an interface"
        else -> "getSecurityLevel(STRONGBOX) returned no interface"
    }
    return StrongBoxBinderObservation(
        failed = failed,
        summary = summary,
        detail = (declarations + queryDetail).joinToString("\n"),
    )
}

private const val HARDWARE_TYPE_UNAVAILABLE = -68
private const val STRONGBOX_KEYMINT_SERVICE = "android.hardware.security.keymint.IKeyMintDevice/strongbox"
private const val KEYMASTER_COMPAT_SERVICE = "android.security.compat"
