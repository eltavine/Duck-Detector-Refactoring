// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.dangerousapps.data.probes

import android.os.IBinder
import android.os.Parcel
import android.os.RemoteException
import com.eltavine.duckdetector.core.platform.HiddenServiceManager
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcDetailKind
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcReport
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcState
import com.eltavine.duckdetector.features.dangerousapps.domain.thanoxIpcReport
import kotlin.coroutines.cancellation.CancellationException

class ThanoxIpcProbe(
    private val serviceLookup: () -> IBinder? = {
        HiddenServiceManager.getService("dropbox").getOrThrow()
    },
) {
    fun run(): ThanoxIpcReport {
        val service = try {
            serviceLookup() ?: return thanoxIpcReport(
                ThanoxIpcState.UNAVAILABLE, ThanoxIpcDetailKind.SERVICE_UNAVAILABLE,
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            return thanoxIpcReport(
                ThanoxIpcState.UNAVAILABLE, ThanoxIpcDetailKind.SERVICE_QUERY_FAILED,
            )
        }

        val data = Parcel.obtain()
        try {
            val reply = Parcel.obtain()
            try {
                // Thanox d964e893: DropBoxManagerProxyProvider enforces IThanos,
                // then writes a raw strong Binder, without an AIDL exception header.
                data.writeInterfaceToken(THANOX_DESCRIPTOR)
                if (!service.transact(THANOX_TRANSACTION, data, reply, 0)) {
                    return thanoxIpcReport(
                        ThanoxIpcState.NOT_OBSERVED, ThanoxIpcDetailKind.TRANSACTION_NOT_HANDLED,
                    )
                }
                if (reply.dataSize() == 0) {
                    return thanoxIpcReport(
                        ThanoxIpcState.INCONCLUSIVE, ThanoxIpcDetailKind.EMPTY_REPLY,
                    )
                }
                reply.setDataPosition(0)
                val server = reply.readStrongBinder() ?: return thanoxIpcReport(
                    ThanoxIpcState.INCONCLUSIVE, ThanoxIpcDetailKind.NO_SERVER_BINDER,
                )
                // An exception Parcel can accompany transact=true. A nonempty reply
                // or a live unrelated Binder does not establish the server's identity.
                val descriptor = server.interfaceDescriptor
                return if (descriptor == THANOX_DESCRIPTOR) {
                    ThanoxIpcReport(ThanoxIpcState.MATCHED, observedDescriptor = descriptor)
                } else {
                    thanoxIpcReport(
                        ThanoxIpcState.INCONCLUSIVE, ThanoxIpcDetailKind.INTERFACE_MISMATCH,
                        observedDescriptor = descriptor,
                    )
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: SecurityException) {
                return thanoxIpcReport(
                    ThanoxIpcState.UNAVAILABLE, ThanoxIpcDetailKind.IPC_DENIED,
                )
            } catch (_: RemoteException) {
                return thanoxIpcReport(
                    ThanoxIpcState.UNAVAILABLE, ThanoxIpcDetailKind.IPC_UNAVAILABLE,
                )
            } catch (_: RuntimeException) {
                return thanoxIpcReport(
                    ThanoxIpcState.INCONCLUSIVE, ThanoxIpcDetailKind.MALFORMED_REPLY,
                )
            } finally {
                reply.recycle()
            }
        } finally {
            data.recycle()
        }
    }
}

private const val THANOX_DESCRIPTOR = "github.tornaco.android.thanos.core.IThanos"
private val THANOX_TRANSACTION =
    "github.tornaco.android.thanos.core.IPC_TRANS_CODE_THANOS_SERVER".hashCode()
