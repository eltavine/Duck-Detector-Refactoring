// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.capability.helperprocess.data

import android.system.ErrnoException
import android.system.Os

/** Namespace identity is read inside each participating process. No other process's procfs is needed. */
public fun readPidNamespace(): String = try {
    Os.readlink("/proc/self/ns/pid")
} catch (failure: ErrnoException) {
    "errno=${failure.errno}"
} catch (_: SecurityException) {
    "denied"
}
