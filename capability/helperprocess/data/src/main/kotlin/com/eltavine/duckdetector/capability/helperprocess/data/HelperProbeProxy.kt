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

package com.eltavine.duckdetector.capability.helperprocess.data

import android.os.IBinder
import android.os.Parcel

internal class HelperProbeProxy(
    private val remote: IBinder,
) {

    fun readVbmetaDigest(): IsolatedVbmetaRead {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            data.writeInterfaceToken(HelperProbeProtocol.DESCRIPTOR)
            check(remote.transact(HelperProbeProtocol.TRANSACTION_READ_VBMETA_DIGEST, data, reply, 0))
            reply.readException()
            val uid = reply.readInt()
            val value = reply.readString()
            if (uid < 0 || value == null) IsolatedVbmetaRead(detail = "Isolated property read unavailable.")
            else IsolatedVbmetaRead(uid = uid, value = value, detail = "Isolated property read completed.")
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    fun collectSnapshot(): String {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            data.writeInterfaceToken(HelperProbeProtocol.DESCRIPTOR)
            remote.transact(
                HelperProbeProtocol.TRANSACTION_COLLECT_SNAPSHOT,
                data,
                reply,
                0,
            )
            reply.readException()
            reply.readString().orEmpty()
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    fun collectProcMountView(): String {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            data.writeInterfaceToken(HelperProbeProtocol.DESCRIPTOR)
            remote.transact(
                HelperProbeProtocol.TRANSACTION_COLLECT_PROC_MOUNT_VIEW,
                data,
                reply,
                0,
            )
            reply.readException()
            reply.readString().orEmpty()
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    fun isNativeAvailable(): Boolean {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            data.writeInterfaceToken(HelperProbeProtocol.DESCRIPTOR)
            remote.transact(
                HelperProbeProtocol.TRANSACTION_IS_NATIVE_AVAILABLE,
                data,
                reply,
                0,
            )
            reply.readException()
            reply.readInt() != 0
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    fun collectProcessGroups(): String {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            data.writeInterfaceToken(HelperProbeProtocol.DESCRIPTOR)
            remote.transact(HelperProbeProtocol.TRANSACTION_COLLECT_PROCESS_GROUPS, data, reply, 0)
            reply.readException()
            reply.readString().orEmpty()
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    fun runSacrificialSyscallPack(): String {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            data.writeInterfaceToken(HelperProbeProtocol.DESCRIPTOR)
            remote.transact(
                HelperProbeProtocol.TRANSACTION_RUN_SACRIFICIAL_SYSCALL_PACK,
                data,
                reply,
                0,
            )
            reply.readException()
            reply.readString().orEmpty()
        } finally {
            data.recycle()
            reply.recycle()
        }
    }
}
