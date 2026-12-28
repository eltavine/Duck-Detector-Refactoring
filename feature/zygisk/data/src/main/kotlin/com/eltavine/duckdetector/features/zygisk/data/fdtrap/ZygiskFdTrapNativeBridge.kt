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

package com.eltavine.duckdetector.features.zygisk.data.fdtrap

import com.eltavine.duckdetector.core.native.DuckDetectorNativeLibrary
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskFdTrapDetailKind

class ZygiskFdTrapNativeBridge {

    fun isNativeAvailable(): Boolean = nativeLoaded

    fun setupTrapFd(cacheDir: String): Int {
        if (!nativeLoaded) {
            return RESULT_NATIVE_UNAVAILABLE
        }
        return runCatching {
            nativeSetupTrapFd(cacheDir)
        }.getOrElse { RESULT_NATIVE_UNAVAILABLE }
    }

    fun verifyTrapFd(fd: Int): Int {
        if (!nativeLoaded) {
            return RESULT_NATIVE_UNAVAILABLE
        }
        return runCatching {
            nativeVerifyTrapFd(fd)
        }.getOrElse { RESULT_NATIVE_UNAVAILABLE }
    }

    fun getTrapDetails(): String {
        return getTrapDetailsSnapshot().text
    }

    fun getTrapDetailsSnapshot(): ZygiskFdTrapDetail {
        if (!nativeLoaded) {
            return ZygiskFdTrapDetail(
                "Native helper unavailable.",
                kind = ZygiskFdTrapDetailKind.NATIVE_HELPER_UNAVAILABLE,
            )
        }
        val text = runCatching {
            nativeGetTrapDetails()
        }.getOrElse {
            return ZygiskFdTrapDetail(
                "Trap details unavailable.",
                kind = ZygiskFdTrapDetailKind.DETAILS_UNAVAILABLE,
            )
        }
        val kind = runCatching {
            detailKindOf(nativeGetTrapDetailKind())
        }.getOrDefault(ZygiskFdTrapDetailKind.RAW)
        val parameter = runCatching {
            nativeGetTrapDetailParameter()
        }.getOrDefault("")
        return ZygiskFdTrapDetail(text = text, kind = kind, parameter = parameter)
    }

    fun cleanupTrapFd(fd: Int) {
        if (!nativeLoaded) {
            return
        }
        runCatching {
            nativeCleanupTrapFd(fd)
        }
    }

    private external fun nativeSetupTrapFd(cacheDir: String): Int

    private external fun nativeVerifyTrapFd(fd: Int): Int

    private external fun nativeGetTrapDetails(): String

    private external fun nativeGetTrapDetailKind(): Int

    private external fun nativeGetTrapDetailParameter(): String

    private external fun nativeCleanupTrapFd(fd: Int)

    companion object {
        const val RESULT_CLEAN = 0
        const val RESULT_EBADF = 1
        const val RESULT_CORRUPTION = 2
        const val RESULT_PROCFS_ANOMALY = 3
        const val RESULT_BIND_FAILED = -2
        const val RESULT_TIMEOUT = -3
        const val RESULT_NATIVE_UNAVAILABLE = -4
        const val RESULT_SKIPPED = -5

        private const val DETAIL_RAW = 0
        private const val DETAIL_NOT_RUN = 1
        private const val DETAIL_SETUP_FAILED = 2
        private const val DETAIL_SETUP_WRITE_FAILED = 3
        private const val DETAIL_SETUP_PREPARED = 4
        private const val DETAIL_VERIFY_EBADF = 5
        private const val DETAIL_VERIFY_FSTAT_FAILED = 6
        private const val DETAIL_VERIFY_DRIFT = 7
        private const val DETAIL_VERIFY_UNSTABLE_TARGET = 8
        private const val DETAIL_VERIFY_SURVIVED = 9

        private fun detailKindOf(code: Int): ZygiskFdTrapDetailKind = when (code) {
            DETAIL_RAW -> ZygiskFdTrapDetailKind.RAW
            DETAIL_NOT_RUN -> ZygiskFdTrapDetailKind.NOT_RUN
            DETAIL_SETUP_FAILED -> ZygiskFdTrapDetailKind.SETUP_FAILED
            DETAIL_SETUP_WRITE_FAILED -> ZygiskFdTrapDetailKind.SETUP_WRITE_FAILED
            DETAIL_SETUP_PREPARED -> ZygiskFdTrapDetailKind.SETUP_PREPARED
            DETAIL_VERIFY_EBADF -> ZygiskFdTrapDetailKind.VERIFY_EBADF
            DETAIL_VERIFY_FSTAT_FAILED -> ZygiskFdTrapDetailKind.VERIFY_FSTAT_FAILED
            DETAIL_VERIFY_DRIFT -> ZygiskFdTrapDetailKind.VERIFY_DRIFT
            DETAIL_VERIFY_UNSTABLE_TARGET -> ZygiskFdTrapDetailKind.VERIFY_UNSTABLE_TARGET
            DETAIL_VERIFY_SURVIVED -> ZygiskFdTrapDetailKind.VERIFY_SURVIVED
            else -> ZygiskFdTrapDetailKind.RAW
        }

        private val nativeLoaded: Boolean
            get() = DuckDetectorNativeLibrary.isLoaded
    }
}
