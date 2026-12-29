package com.eltavine.duckdetector.features.nativeroot.data.probes

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.features.nativeroot.data.native.CgroupProcessLeakNativeEntry
import com.eltavine.duckdetector.features.nativeroot.data.native.CgroupProcessLeakNativePath
import com.eltavine.duckdetector.features.nativeroot.data.native.NativeRootNativeSnapshot
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFinding
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodResult
import com.eltavine.duckdetector.features.nativeroot.domain.TextArg
import com.eltavine.duckdetector.features.nativeroot.domain.UiText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NativeRootRuntimeCopyMappingTest {
    @Test
    fun credentialCopiesCoverEverySummaryFailureAndThreadState() {
        val status = "Name:\tdemo\nUid:\t10041\t10041\t10041\t10041\n"
        val thread = longArrayOf(0, 10041, 10041, 10041)
        val consistent = evaluateCredentials(status, 10041, thread)
        consistent.assertIds(NativeRootCopyId.SELF_UIDS_SUMMARY_CONSISTENT, NativeRootCopyId.SELF_UIDS_DETAIL)
        assertEquals(emptyList<NativeRootCopyId>(), consistent.ids() - RuntimeIds.SELF)

        val results = listOf(
            consistent,
            evaluateCredentials(status, 10040, thread),
            evaluateCredentials("Uid:\t0\t10041\t10041\t10041", 10041, thread),
            evaluateCredentials("", 10041, null),
            evaluateCredentials(status, 10041, longArrayOf(13, 0, 0, 0)),
            evaluateCredentials(status, 10041, longArrayOf(0, 10041, 10041)),
            evaluateCredentials(
                "", 10041, thread, "Permission denied",
                DomainCopyText.Message(NativeRootCopyId.SELF_UIDS_STATUS_PERMISSION_DENIED),
            ),
        )
        results[1].assertIds(NativeRootCopyId.SELF_UIDS_SUMMARY_MISMATCH)
        results[2].assertIds(NativeRootCopyId.SELF_UIDS_SUMMARY_ZERO)
        results[3].assertIds(
            NativeRootCopyId.SELF_UIDS_SUMMARY_INCOMPLETE,
            NativeRootCopyId.SELF_UIDS_STATUS_MALFORMED,
            NativeRootCopyId.SELF_UIDS_THREAD_UNAVAILABLE,
        )
        results[4].assertIds(NativeRootCopyId.SELF_UIDS_THREAD_ERRNO)
        results[5].assertIds(NativeRootCopyId.SELF_UIDS_THREAD_INVALID)
        results[6].assertIds(NativeRootCopyId.SELF_UIDS_STATUS_PERMISSION_DENIED)
        assertEquals(RuntimeIds.SELF, results.flatMap { it.ids() }.toSet())
    }

    @Test
    fun privilegedIdentityCopiesSeparateEveryAuditSummary() {
        val root = RootProcessSample(124, "example", 0, 0, 120, "org.example.app:remote --option")
        val app = PrivilegedPackage(10045, true, "/system/priv-app/Example/Example.apk")
        val results = listOf(
            auditPrivilegedNames(listOf(root), 0) { app },
            auditPrivilegedNames(listOf(root.copy(uid = 10045)), 0) { app },
            auditPrivilegedNames(listOf(root), 0) { null },
            auditPrivilegedNames(listOf(root), 0) { app.copy(system = false) },
        )
        results[0].assertIds(NativeRootCopyId.PRIV_SUMMARY_NAME_OVERLAP, NativeRootCopyId.PRIV_DETAIL)
        results[1].assertIds(NativeRootCopyId.PRIV_SUMMARY_NO_CANDIDATES)
        results[2].assertIds(NativeRootCopyId.PRIV_SUMMARY_PARTIAL)
        results[3].assertIds(NativeRootCopyId.PRIV_SUMMARY_NO_OVERLAP)
        assertEquals(RuntimeIds.PRIVILEGED, results.flatMap { it.ids() }.toSet())
    }

    @Test
    fun socketDiagnosticCopiesCoverScopeDenialAndCreationOutcomes() {
        val domain = "u:r:untrusted_app:s0"
        val results = listOf(
            diagnosticSocketCheck(domain, 38) { error("future API") },
            diagnosticSocketCheck("u:r:priv_app:s0", 36) { error("outside scope") },
            diagnosticSocketCheck(domain, 36) { SocketAttempt.DENIED to 13 },
            diagnosticSocketCheck(domain, 36) { SocketAttempt.OPENED to 0 },
            diagnosticSocketCheck(domain, 36) { SocketAttempt.CLOSE_ERROR to 9 },
            diagnosticSocketCheck(domain, 36) { SocketAttempt.UNSUPPORTED to 93 },
            diagnosticSocketCheck(domain, 36) { SocketAttempt.SECURITY_EXCEPTION to 1 },
            diagnosticSocketCheck(domain, 36) { SocketAttempt.ERROR to 5 },
        )
        results[0].assertIds(NativeRootCopyId.SOCK_DIAG_SUMMARY_UNSUPPORTED, NativeRootCopyId.SOCK_DIAG_NO_BASELINE)
        results[1].assertIds(NativeRootCopyId.SOCK_DIAG_NOT_EVALUATED, NativeRootCopyId.SOCK_DIAG_DOMAIN_UNCONFIRMED)
        results[2].assertIds(NativeRootCopyId.SOCK_DIAG_SUMMARY_DENIED, NativeRootCopyId.SOCK_DIAG_DETAIL)
        results[3].assertIds(NativeRootCopyId.SOCK_DIAG_SUMMARY_ALLOWED)
        results[4].assertIds(NativeRootCopyId.SOCK_DIAG_SUMMARY_CLOSE_FAILED)
        results[5].assertIds(NativeRootCopyId.SOCK_DIAG_SUMMARY_UNSUPPORTED)
        results[6].assertIds(NativeRootCopyId.SOCK_DIAG_SUMMARY_RESTRICTED)
        results[7].assertIds(NativeRootCopyId.SOCK_DIAG_DETAIL)
        assertEquals(RuntimeIds.SOCKET, results.flatMap { it.ids() }.filter { it in RuntimeIds.SOCKET }.toSet())
    }

    @Test
    fun pageResidencyCopiesCoverControlGapsAndBothVerdicts() {
        fun snapshot(hits: Int) = NativeRootNativeSnapshot(
            available = true,
            kernelPatchSuperkeyAvailable = true,
            kernelPatchSuperkeyCheckedCount = 4,
            kernelPatchSuperkeyHitCount = hits,
            kernelPatchSuperkey = hits > 0,
        )
        val noScope = comparePageResidency(NativeRootNativeSnapshot(), null)
        val missing = comparePageResidency(snapshot(0), null)
        val seccomp = comparePageResidency(snapshot(0), intArrayOf(4, 0, 1, 1))
        val outOfScope = comparePageResidency(snapshot(0), intArrayOf(3, 0, 1, 0))
        val agrees = comparePageResidency(snapshot(0), intArrayOf(4, 0, 1, 0))
        val differs = comparePageResidency(snapshot(2), intArrayOf(4, 0, 1, 0))
        noScope.assertIds(NativeRootCopyId.PAGE_PAIR_REASON_NO_SCOPE)
        missing.assertIds(NativeRootCopyId.PAGE_PAIR_REASON_MISSING_SAMPLE)
        seccomp.assertIds(NativeRootCopyId.PAGE_PAIR_REASON_SECCOMP)
        outOfScope.assertIds(NativeRootCopyId.PAGE_PAIR_REASON_OUT_OF_SCOPE)
        agrees.assertIds(NativeRootCopyId.PAGE_PAIR_SUMMARY_AGREE, NativeRootCopyId.PAGE_PAIR_DETAIL)
        differs.assertIds(NativeRootCopyId.PAGE_PAIR_SUMMARY_DIFFERS, NativeRootCopyId.PAGE_PAIR_DETAIL)
        val results = listOf(noScope, missing, seccomp, outOfScope, agrees, differs)
        assertEquals(
            RuntimeIds.PAGE_PAIR,
            results.flatMap { it.ids() }.filter { it in RuntimeIds.PAGE_PAIR }.toSet(),
        )
    }

    @Test
    fun cgroupCopiesMapStableTokensAndVisibilityEvidence() {
        val entry = CgroupProcessLeakNativeEntry(
            uidPath = "uid_10041", cgroupUid = 10041, pid = 42, procUid = 10041,
            procContext = "u:r:magisk:s0", comm = "magiskd", cmdline = "magiskd",
        )
        val alive = CgroupProcessLiveness(true, listOf("proc/42"))
        val dead = CgroupProcessLiveness(false, emptyList())
        val labels = mapOf(
            "lspd" to NativeRootCopyId.CGROUP_LABEL_LSPOSED_COMPANION,
            "lsposed" to NativeRootCopyId.CGROUP_LABEL_LSPOSED_COMPANION,
            "zygisk" to NativeRootCopyId.CGROUP_LABEL_RESIDUE_PROCESS,
            "riru" to NativeRootCopyId.CGROUP_LABEL_RESIDUE_PROCESS,
            "shamiko" to NativeRootCopyId.CGROUP_LABEL_RESIDUE_PROCESS,
            "xposed" to NativeRootCopyId.CGROUP_LABEL_RESIDUE_PROCESS,
            ":su:" to NativeRootCopyId.CGROUP_LABEL_ROOT_DOMAIN_CONTEXT,
            "magisk" to NativeRootCopyId.CGROUP_LABEL_PROCESS_CONTEXT,
            "kernelsu" to NativeRootCopyId.CGROUP_LABEL_PROCESS_CONTEXT,
            "apatch" to NativeRootCopyId.CGROUP_LABEL_PROCESS_CONTEXT,
            "unconfined" to NativeRootCopyId.CGROUP_LABEL_PROCESS_CONTEXT,
            "permissive" to NativeRootCopyId.CGROUP_LABEL_PROCESS_CONTEXT,
        )
        val ids = mutableSetOf<NativeRootCopyId>()
        labels.forEach { (token, expected) ->
            val copy = cgroupTokenCopy(entry, CgroupProcessRule(token, "raw $token"), alive)
            assertEquals(listOf(expected), copy.label.ids())
            ids += copy.label.ids()
            ids += copy.detail!!.ids()
        }
        val uid = cgroupUidMismatchCopy(entry, dead)
        assertEquals(listOf(NativeRootCopyId.FINDING_CGROUP_UID_MISMATCH), uid.label.ids())
        ids += uid.label.ids()
        ids += uid.detail!!.ids()
        val context = cgroupContextCopy(entry, CgroupProcessRule(":su:", "raw :su:"), false, alive)
        assertEquals(listOf(NativeRootCopyId.CGROUP_LABEL_ROOT_DOMAIN_CONTEXT), context.label.ids())
        ids += context.label.ids()
        val lsposed = cgroupContextCopy(entry, CgroupProcessRule(":su:", "raw :su:"), true, alive)
        assertEquals(listOf(NativeRootCopyId.FINDING_LSPOSED_ROOT_CONTEXT), lsposed.label.ids())
        ids += lsposed.label.ids()
        ids += context.detail!!.ids() + lsposed.detail!!.ids()
        val visible = cgroupVisibilityCopy(
            entry, alive, CgroupProcessLeakNativePath("uid_10041", 10041, true, 3),
        )
        val hidden = cgroupVisibilityCopy(entry, dead, null)
        ids += visible.label.ids() + hidden.label.ids()
        ids += visible.detail!!.ids() + hidden.detail!!.ids()
        val result = cgroupResultCopy(1, 1, 2, 0, 1)
        ids += result.ids()
        assertEquals(RuntimeIds.CGROUP, ids.filter { it in RuntimeIds.CGROUP }.toSet())
    }

    @Test
    fun ptyCopiesCoverEveryClassifiedOutcomeAndRetainedPositive() {
        val control = "package:/data/app/~~a==/com.example/base.apk\n"
        val other = "package:/data/app/~~b==/com.other/base.apk\n"
        val unavailable = PtyBinderObservation.run(null)
        unavailable.assertIds(
            NativeRootCopyId.FINDING_APP_PTY,
            NativeRootCopyId.VALUE_UNAVAILABLE,
            NativeRootCopyId.PTY_DETAIL_APP_UNAVAILABLE,
        )
        val invalid = PtyBinderObservation.classify("", null, null, false)
        val matched = PtyBinderObservation.classify(control, control, null, false)
        val unverified = PtyBinderObservation.classify(control, other, null, false)
        val rejected = PtyBinderObservation.classify(control, null, control, true)
        val inconclusive = PtyBinderObservation.classify(control, null, null, false)
        invalid.assertIds(NativeRootCopyId.PTY_DETAIL_INVALID_CONTROL)
        matched.assertIds(NativeRootCopyId.PTY_DETAIL_PATHS_MATCH)
        unverified.assertIds(NativeRootCopyId.PTY_DETAIL_UNVERIFIED_OUTPUT)
        rejected.assertIds(NativeRootCopyId.PTY_VALUE_REJECTED, NativeRootCopyId.PTY_DETAIL_REJECTED)
        inconclusive.assertIds(NativeRootCopyId.PTY_DETAIL_INCONCLUSIVE)
        val retained = PtyBinderObservation.retainPositive(inconclusive, matched)
        retained.assertIds(NativeRootCopyId.PTY_DETAIL_RETAINED, NativeRootCopyId.PTY_DETAIL_PATHS_MATCH)
        val results = listOf(unavailable, invalid, matched, unverified, rejected, inconclusive, retained)
        assertEquals(
            RuntimeIds.PTY,
            results.flatMap { it.ids() }.filter { it in RuntimeIds.PTY }.toSet(),
        )
    }

    private object RuntimeIds {
        val SELF = setOf(
            NativeRootCopyId.SELF_UIDS_SUMMARY_ZERO, NativeRootCopyId.SELF_UIDS_SUMMARY_MISMATCH,
            NativeRootCopyId.SELF_UIDS_SUMMARY_INCOMPLETE, NativeRootCopyId.SELF_UIDS_SUMMARY_CONSISTENT,
            NativeRootCopyId.SELF_UIDS_DETAIL, NativeRootCopyId.SELF_UIDS_STATUS_MALFORMED,
            NativeRootCopyId.SELF_UIDS_STATUS_PERMISSION_DENIED, NativeRootCopyId.SELF_UIDS_THREAD_UNAVAILABLE,
            NativeRootCopyId.SELF_UIDS_THREAD_ERRNO, NativeRootCopyId.SELF_UIDS_THREAD_INVALID,
        )
        val PRIVILEGED = setOf(
            NativeRootCopyId.PRIV_SUMMARY_NAME_OVERLAP, NativeRootCopyId.PRIV_SUMMARY_NO_CANDIDATES,
            NativeRootCopyId.PRIV_SUMMARY_PARTIAL, NativeRootCopyId.PRIV_SUMMARY_NO_OVERLAP,
            NativeRootCopyId.PRIV_DETAIL,
        )
        val SOCKET = setOf(
            NativeRootCopyId.SOCK_DIAG_SUMMARY_UNSUPPORTED, NativeRootCopyId.SOCK_DIAG_SUMMARY_DENIED,
            NativeRootCopyId.SOCK_DIAG_SUMMARY_ALLOWED, NativeRootCopyId.SOCK_DIAG_SUMMARY_CLOSE_FAILED,
            NativeRootCopyId.SOCK_DIAG_SUMMARY_RESTRICTED, NativeRootCopyId.SOCK_DIAG_NOT_EVALUATED,
            NativeRootCopyId.SOCK_DIAG_NO_BASELINE, NativeRootCopyId.SOCK_DIAG_DOMAIN_UNCONFIRMED,
            NativeRootCopyId.SOCK_DIAG_DETAIL,
        )
        val PAGE_PAIR = setOf(
            NativeRootCopyId.PAGE_PAIR_SUMMARY_DIFFERS, NativeRootCopyId.PAGE_PAIR_SUMMARY_AGREE,
            NativeRootCopyId.PAGE_PAIR_DETAIL, NativeRootCopyId.PAGE_PAIR_REASON_NO_SCOPE,
            NativeRootCopyId.PAGE_PAIR_REASON_MISSING_SAMPLE, NativeRootCopyId.PAGE_PAIR_REASON_SECCOMP,
            NativeRootCopyId.PAGE_PAIR_REASON_OUT_OF_SCOPE,
        )
        val CGROUP = setOf(
            NativeRootCopyId.CGROUP_LABEL_LSPOSED_COMPANION, NativeRootCopyId.CGROUP_LABEL_RESIDUE_PROCESS,
            NativeRootCopyId.CGROUP_LABEL_ROOT_DOMAIN_CONTEXT, NativeRootCopyId.CGROUP_LABEL_PROCESS_CONTEXT,
            NativeRootCopyId.CGROUP_UID_MISMATCH_DETAIL, NativeRootCopyId.CGROUP_TOKEN_DETAIL,
            NativeRootCopyId.CGROUP_CONTEXT_DETAIL, NativeRootCopyId.CGROUP_VISIBILITY_DETAIL_CONFIRMED,
            NativeRootCopyId.CGROUP_VISIBILITY_DETAIL_UNCONFIRMED, NativeRootCopyId.CGROUP_LIVENESS_CONFIRMED,
            NativeRootCopyId.CGROUP_LIVENESS_UNCONFIRMED, NativeRootCopyId.CGROUP_VISIBILITY_PID_COUNT,
            NativeRootCopyId.CGROUP_RESULT_DETAIL,
        )
        val PTY = setOf(
            NativeRootCopyId.PTY_VALUE_REJECTED, NativeRootCopyId.PTY_DETAIL_APP_UNAVAILABLE,
            NativeRootCopyId.PTY_DETAIL_INVALID_CONTROL, NativeRootCopyId.PTY_DETAIL_PATHS_MATCH,
            NativeRootCopyId.PTY_DETAIL_UNVERIFIED_OUTPUT, NativeRootCopyId.PTY_DETAIL_REJECTED,
            NativeRootCopyId.PTY_DETAIL_INCONCLUSIVE, NativeRootCopyId.PTY_DETAIL_RETAINED,
        )
    }

    private fun DomainCopyText<*>.ids(): List<NativeRootCopyId> = when (this) {
        is DomainCopyText.Literal -> emptyList()
        is DomainCopyText.Message -> listOfNotNull(key as? NativeRootCopyId) + args.flatMap { it.ids() }
        is DomainCopyText.Plural -> listOfNotNull(key as? NativeRootCopyId) + args.flatMap { it.ids() }
        is DomainCopyText.Join -> emptyList()
    }

    private fun DomainCopyArg<*>.ids(): List<NativeRootCopyId> = when (this) {
        is DomainCopyArg.Nested -> text.ids()
        else -> emptyList()
    }

    private fun NativeRootMethodResult.ids(): List<NativeRootCopyId> = buildList {
        copy?.let { typed ->
            typed.label?.let { addAll(it.ids()) }
            addAll(typed.summary.ids())
            addAll(typed.detail.ids())
        }
    }

    private fun NativeRootFinding.ids(): List<NativeRootCopyId> = buildList {
        copy?.let { typed ->
            addAll(typed.label.ids())
            typed.value?.let { addAll(it.ids()) }
            typed.detail?.let { addAll(it.ids()) }
        }
    }

    private fun NativeRootMethodResult.assertIds(vararg expected: NativeRootCopyId) {
        val actual = ids()
        val missing = expected.filterNot { it in actual }
        assertTrue("missing $missing in $actual", missing.isEmpty())
    }

    private fun NativeRootFinding.assertIds(vararg expected: NativeRootCopyId) {
        val actual = ids()
        val missing = expected.filterNot { it in actual }
        assertTrue("missing $missing in $actual", missing.isEmpty())
    }
}
