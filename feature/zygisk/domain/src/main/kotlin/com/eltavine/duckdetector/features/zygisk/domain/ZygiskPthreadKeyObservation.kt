// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.zygisk.domain

enum class ZygiskPthreadKeyState(val label: String) {
    NOT_COLLECTED("Not collected"),
    COLLECTED("Evaluated"),
    UNSUPPORTED("Unsupported"),
    UNAVAILABLE("Unavailable"),
    PERMISSION_DENIED("Permission limited"),
    INVALID("Invalid layout"),
    PARTIAL("Partially evaluated"),
}

data class ZygiskPthreadKeyObservation(
    val state: ZygiskPthreadKeyState = ZygiskPthreadKeyState.NOT_COLLECTED,
    val dumpable: Int = -1,
    val activeKeys: Int = 0,
    val deletedKeys: Int = 0,
    val staleUnmappedDestructors: Int = 0,
    val danglingActiveDestructors: Int = 0,
    val anonymousDestructors: Int = 0,
    val detail: String = "Thread-key destructor table was not evaluated.",
) {
    val hasEvidence: Boolean
        get() = staleUnmappedDestructors > 0 ||
            danglingActiveDestructors > 0 ||
            anonymousDestructors > 0
}
