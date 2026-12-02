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

package com.eltavine.duckdetector.features.sui.data.repository

import android.content.Intent
import android.os.Build
import android.os.Parcel

internal object VerifiedLegacyBroadcastCarrier {
    private const val DESCRIPTOR = "android.app.IActivityManager"
    private const val API37_DEVICE_PREFIX = "google/sdk_gphone16k_x86_64/emu64xa16k:DEV/CP41.260731.005.B1/"
    private const val A37_BROADCAST = 0x19
    private const val A37_BROADCAST_WITH_FEATURE = 0x1a

    data class Codes(val broadcast: Int, val withFeature: Int)

    /** Only proceed when the source-verified Android build is an exact match. */
    fun supportedCodes(): Codes? {
        if (Build.VERSION.SDK_INT == 37 && Build.FINGERPRINT.startsWith(API37_DEVICE_PREFIX)) {
            return Codes(A37_BROADCAST, A37_BROADCAST_WITH_FEATURE)
        }
        // Reflecting a numeric transaction field is NOT sufficient to verify
        // that the full AIDL payload below is valid on other SDK/OEM releases.
        return null
    }

    /**
     * This is the explicitly gated, source-verified AIDL payload layout.
     * The default null Intent is diagnostic-only. The callback collector may
     * supply an explicit Intent after the package and process identity checks.
     * The platform may reply with a service exception; retain it as evidence.
     *
     * The payload must be reverified for future AOSP builds.
     */
    internal fun prepare(code: Int, codes: Codes, intent: Intent? = null): Parcel = Parcel.obtain().apply {
        writeInterfaceToken(DESCRIPTOR)
        if (code == codes.broadcast || code == codes.withFeature) {
            writeStrongBinder(null) // IApplicationThread
            if (code == codes.withFeature) writeString(null) // callingFeatureId
            if (intent == null) {
                writeInt(0) // Null Intent: no real broadcast.
            } else {
                writeInt(1)
                intent.writeToParcel(this, 0)
            }
            writeString(null) // resolvedType
            writeStrongBinder(null) // IIntentReceiver
            writeInt(0) // resultCode
            writeString(null) // resultData
            writeInt(0) // resultExtras Bundle=null
            writeStringArray(null) // requiredPermissions
            if (code == codes.withFeature) {
                writeStringArray(null) // excludedPermissions
                writeStringArray(null) // excludedPackages
            }
            writeInt(0) // appOp
            writeInt(0) // options Bundle=null
            writeInt(0) // serialized=false
            writeInt(0) // sticky=false
            writeInt(0) // userId=0
        } else {
            writeInt(0) // invalid transaction control, never handled
        }
        setDataPosition(0)
    }

}
