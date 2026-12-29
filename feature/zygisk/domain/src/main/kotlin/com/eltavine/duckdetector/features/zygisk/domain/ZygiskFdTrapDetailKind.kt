/* SPDX-License-Identifier: Apache-2.0 */
package com.eltavine.duckdetector.features.zygisk.domain

/**
 * Typed presentation classification for FD-trap runtime explanations.
 *
 * Only fixed explanations that DuckDetector itself emits are classified. Probe evidence,
 * errno text, exception messages and unrecognized native codes remain [RAW] and are rendered
 * verbatim; the canonical `detail` text is never rewritten by this classification.
 */
enum class ZygiskFdTrapDetailKind {
    RAW,
    NOT_RUN,
    SETUP_FAILED,
    SETUP_WRITE_FAILED,
    SETUP_PREPARED,
    VERIFY_EBADF,
    VERIFY_FSTAT_FAILED,
    VERIFY_DRIFT,
    VERIFY_UNSTABLE_TARGET,
    VERIFY_SURVIVED,
    SERVICE_NULL_DESCRIPTOR,
    SERVICE_VERIFICATION_FAILED,
    NATIVE_BRIDGE_UNAVAILABLE,
    SERVICE_TIMEOUT,
    SERVICE_STOPPED_BEFORE_CONNECT,
    SERVICE_NULL_BINDER,
    SERVICE_NATIVE_UNAVAILABLE,
    BINDER_CALL_FAILED,
    SERVICE_BINDING_DIED,
    SERVICE_BIND_FAILED,
    SKIPPED_DEBUGGER,
    NATIVE_HELPER_UNAVAILABLE,
    DETAILS_UNAVAILABLE,
}
