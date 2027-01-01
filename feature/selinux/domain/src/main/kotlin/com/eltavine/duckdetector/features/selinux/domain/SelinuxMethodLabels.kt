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

package com.eltavine.duckdetector.features.selinux.domain

/** The app zygote oracles whose results the report reads beyond their text; [label] is the method each is listed under. */
enum class SelinuxOracle(val label: String) {
    CONTEXT_VALIDITY("Context validity oracle"),
    KSU_CONTEXT_TIMING("ksu_types timing with invalid types"),
    XXKSU_FD_REUSE("xxksu SELinuxFS same-FD transaction state"),
    XXKSU_ACCESS_TAIL("xxksu SELinuxFS ignored access tail"),
    XXKSU_CONTEXT_NUL("xxksu SELinuxFS ignored context NUL tail"),
    KSU_PROC_ATTR_TIMING("ksu_types timing with invalid types (setprocattr)"),
    SOCKET_CONTEXT("App Zygote Netlink socket context recognition"),
    PROC_ATTR_CURRENT_WRITE("app_zygote attr/current write"),
    POLICYLOAD_SEQNO("App-zygote seqno oracle"),
    DIRTY_SEPOLICY_RAW("DirtySepolicy raw access protocol"),
    SIDTAB_CONSISTENCY("SID-table query consistency"),
    ATTR_CURRENT_TIMING("SELinux Hide attr/current timing (experimental)"),
    APP_ZYGOTE_AVC_LOOKUPS("App Zygote AVC lookup profile (experimental)"),
    STATUS_MMAP_ABI("Status mmap ABI conformance"),
    APP_ZYGOTE_ATTR_TIMING("App Zygote attr/current timing (experimental)"),
    APP_ZYGOTE_MOUNT("App zygote mount permissions and ID comparison"),
    TIOCSTI_BOUNDARY("TIOCSTI ioctl boundary"),
    ISOLATED_APP_DATA_BOUNDARY("Isolated app data-dir boundary"),
}

/**
 * The ordinary-process TIOCSTI probe's verdict; [label] is the status it is shown with.
 * Only a non-EACCES errno or a successful ioctl while SELinux is not permissive is evidence.
 */
enum class SelinuxTiocstiBoundaryVerdict(val label: String) {
    DENIED_EACCES("Denied (EACCES)"),
    NOT_DENIED("Not denied by SELinux"),
    ALLOWED("TIOCSTI succeeded"),
    UNAVAILABLE("Unavailable"),
    INCONCLUSIVE("Inconclusive"),
}

data class SelinuxTiocstiBoundaryReading(
    val verdict: SelinuxTiocstiBoundaryVerdict,
    val tracerPid: Int = 0,
    val tiocstiErrno: Int = 0,
)

/**
 * The isolated-app app-data access probe's verdict; [label] is the status it is shown with.
 * Only [ALLOWED_ENFORCING] is evidence: the other states cannot exclude modified policy.
 */
enum class SelinuxIsolatedBoundaryVerdict(val label: String) {
    DENIED_EACCES("Denied (EACCES)"),
    ALLOWED_ENFORCING("Access allowed while enforcing"),
    ALLOWED_PERMISSIVE("Access allowed (permissive)"),
    UNSUPPORTED("Unsupported"),
    UNAVAILABLE("Unavailable"),
    INCONCLUSIVE("Inconclusive"),
}

data class SelinuxIsolatedBoundaryReading(
    val verdict: SelinuxIsolatedBoundaryVerdict,
    val statErrno: Int = 0,
    val enforceValue: Int? = null,
)

/** The status node mmap/mprotect requests the conformance probe sends; [label] is the report text. */
enum class SelinuxStatusAbiRequest(val label: String) {
    TWO_PAGE_SHARED("2-page shared mmap"),
    OFFSET_SHARED("mmap at page offset 1"),
    WRITABLE_PRIVATE("writable private mmap"),
    MPROTECT_WRITE("mprotect to writable"),
}

/**
 * The status mmap ABI oracle's verdict; [label] is the status it is shown with. Only
 * [ABI_VIOLATION] is evidence: the others, including [NO_VIOLATION], cannot exclude a hidden
 * handler because a hook that keeps the upstream checks answers like stock.
 */
enum class SelinuxStatusAbiVerdict(val label: String) {
    ABI_VIOLATION("ABI violation"),
    NO_VIOLATION("No violation observed"),
    UNAVAILABLE("Unavailable"),
    INCONCLUSIVE("Inconclusive"),
}

/** The status mmap ABI oracle's verdict and the requests the status node granted. */
data class SelinuxStatusAbiReading(
    val verdict: SelinuxStatusAbiVerdict,
    val violatedRequests: List<SelinuxStatusAbiRequest> = emptyList(),
    val pageSize: Long? = null,
    val notes: List<String> = emptyList(),
)

/** The context validity oracle's reading of the two KSU-specific contexts; [label] is the status it is shown with. */
enum class SelinuxContextValidityVerdict(val label: String) {
    CLEAN("00"),
    KSU_PRESENT("11"),
    AMBIGUOUS("01/10"),
    SELF_TEST_FAILED("Self-test failed"),
    UNSUPPORTED("Unsupported"),
}

/** The context validity oracle's verdict and the state of the app zygote carrier it ran in. */
data class SelinuxContextValidityReading(
    val verdict: SelinuxContextValidityVerdict,
    val carrier: AppZygoteCarrierSupportState,
    /**
     * Whether the oracle's repeated writes disagreed after its self-test controls passed.
     * False when oracle controls themselves failed so control failures stay distinct from instability.
     */
    val repeatabilityFailed: Boolean = false,
)

/**
 * The controlled app_zygote attr/current probe's reading; [label] is the status it is shown with.
 * Only [CONTEXT_RECOGNIZED] is evidence: the others, including [NOT_RECOGNIZED], cannot exclude a
 * hidden policy.
 */
enum class SelinuxProcAttrCurrentVerdict(val label: String) {
    CONTEXT_RECOGNIZED("Context recognized"),
    NOT_RECOGNIZED("Tested contexts not recognized"),
    PERMISSION_LIMITED("Permission limited"),
    UNSUPPORTED("Unsupported"),
    UNAVAILABLE("Unavailable"),
    INCONCLUSIVE("Inconclusive"),
}

object SelinuxPolicyloadSeqnoLabels {
    const val STATUS_CLEAN = "Clean"
    const val STATUS_SUSPICIOUS = "Seqno split"
    const val STATUS_PAGE_FAULTED = "Status page faulted"
    const val STATUS_INCONCLUSIVE = "Info"
    const val STATUS_UNAVAILABLE = "Unavailable"
}

/** The checkers whose SELinux policy rule queries the report lists; [prefix] starts each query's method. */
enum class SelinuxPolicyRuleSet(val prefix: String) {
    DIRTY_SEPOLICY("Dirty sepolicy rule: "),
    POLICY_OBSERVATION("SELinux policy observation: "),
    DROIDSPACES("Droidspaces checker: "),
    MSD("MSD checker: "),
}

/** Live policy's answer to a rule query; [label] is the status it is shown with. */
enum class SelinuxRuleVerdict(val label: String) {
    ALLOWED("Allowed"),
    DENIED("Denied"),
    UNAVAILABLE("Unavailable"),
}

/** One policy rule query: the checker that asked, the queried edge and live policy's answer. */
data class SelinuxPolicyRule(
    val set: SelinuxPolicyRuleSet,
    val edge: String,
    val verdict: SelinuxRuleVerdict,
) {
    val method: String get() = set.prefix + edge
}
