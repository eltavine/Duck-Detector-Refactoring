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

package com.eltavine.duckdetector.capability.selinuxpolicy.data

import android.os.IBinder
import android.os.Parcel

internal class SelinuxIsolatedProbeProxy(
    private val remote: IBinder,
) {

    fun collectProbe(): String {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            data.writeInterfaceToken(SelinuxIsolatedProbeProtocol.DESCRIPTOR)
            val handled = remote.transact(
                SelinuxIsolatedProbeProtocol.TRANSACTION_COLLECT_PROBE,
                data,
                reply,
                0,
            )
            if (!handled) {
                throw IllegalStateException("The isolated probe Binder transaction was not handled.")
            }
            reply.readException()
            reply.readString().orEmpty()
        } finally {
            data.recycle()
            reply.recycle()
        }
    }
}
