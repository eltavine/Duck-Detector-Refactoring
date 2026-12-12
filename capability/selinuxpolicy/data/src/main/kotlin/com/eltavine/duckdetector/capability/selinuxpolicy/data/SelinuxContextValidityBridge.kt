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

import com.eltavine.duckdetector.core.native.DuckDetectorNativeLibrary
import com.eltavine.duckdetector.core.native.NativePayloadCodec
import com.eltavine.duckdetector.core.native.NativePayloadContract
import com.eltavine.duckdetector.core.native.NativeSnapshotCollector

public open class SelinuxContextValidityBridge(
    private val collector: NativeSnapshotCollector = NativeSnapshotCollector.Default,
) {

    public open fun collectLocalSnapshot(): SelinuxContextValiditySnapshot = collector.collect(
        // No status page probe ran in this process, so libselinux is not trusted with the page.
        readPayload = { nativeCollectContextValiditySnapshotInternal(allowAccessChecks = false) },
        parse = ::parse,
        unavailable = { status ->
            // Previously an unloadable library produced a fixed reason while a probe that threw
            // produced no reason at all, which read as a successful scan that found nothing.
            SelinuxContextValiditySnapshot(
                failureReason = status.explain("Native SELinux context validity snapshot was unavailable"),
                collection = status,
            )
        },
    )

    internal fun parse(raw: String): SelinuxContextValiditySnapshot {
        if (raw.isBlank()) {
            return SelinuxContextValiditySnapshot()
        }

        NativePayloadContract.requireKeys(raw, "AVAILABLE")

        var snapshot = SelinuxContextValiditySnapshot()
        val notes = mutableListOf<String>()
        val dirtyPolicyNotes = mutableListOf<String>()
        val javaDirtyPolicyNotes = mutableListOf<String>()
        val dirtyPolicyAdditionalRules = mutableMapOf<String, Boolean>()
        val javaDirtyPolicyAdditionalRules = mutableMapOf<String, Boolean>()
        val policyloadSeqnoNotes = mutableListOf<String>()
        val statusAbiNotes = mutableListOf<String>()
        val procAttrCurrentResults = mutableListOf<SelinuxProcAttrCurrentResult>()

        raw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .forEach { line ->
                when {
                    line.startsWith("DIRTY_POLICY_NOTE=") -> dirtyPolicyNotes += line.removePrefix("DIRTY_POLICY_NOTE=")
                        .decodeValue()

                    line.startsWith("JAVA_DIRTY_POLICY_NOTE=") -> javaDirtyPolicyNotes += line.removePrefix("JAVA_DIRTY_POLICY_NOTE=")
                        .decodeValue()

                    line.startsWith("DIRTY_POLICY_EXTRA_RULE=") -> {
                        val pair = line.removePrefix("DIRTY_POLICY_EXTRA_RULE=").decodeValue().split('|')
                        if (pair.size == 2 && pair[1] in listOf("0", "1")) {
                            dirtyPolicyAdditionalRules[pair[0]] = pair[1] == "1"
                        }
                    }

                    line.startsWith("JAVA_DIRTY_POLICY_EXTRA_RULE=") -> {
                        val pair = line.removePrefix("JAVA_DIRTY_POLICY_EXTRA_RULE=").decodeValue().split('|')
                        if (pair.size == 2 && pair[1] in listOf("0", "1")) {
                            javaDirtyPolicyAdditionalRules[pair[0]] = pair[1] == "1"
                        }
                    }

                    line.startsWith("POLICYLOAD_SEQNO_NOTE=") -> policyloadSeqnoNotes += line.removePrefix("POLICYLOAD_SEQNO_NOTE=")
                        .decodeValue()

                    line.startsWith("STATUS_ABI_NOTE=") -> statusAbiNotes += line.removePrefix("STATUS_ABI_NOTE=")
                        .decodeValue()

                    line.startsWith("NOTE=") -> notes += line.removePrefix("NOTE=")
                        .decodeValue()

                    line.startsWith("PROC_ATTR_CURRENT_RESULT=") ->
                        SelinuxProcAttrCurrentPayloadCodec.decode(
                            line.removePrefix("PROC_ATTR_CURRENT_RESULT=").decodeValue(),
                        )?.let(procAttrCurrentResults::add)

                    line.contains('=') -> {
                        val key = line.substringBefore('=')
                        val value = line.substringAfter('=')
                        snapshot = snapshot.applyEntry(key, value)
                    }
                }
            }

        return snapshot.copy(
            dirtyPolicyNotes = dirtyPolicyNotes,
            javaDirtyPolicyNotes = javaDirtyPolicyNotes,
            dirtyPolicyAdditionalRules = dirtyPolicyAdditionalRules,
            javaDirtyPolicyAdditionalRules = javaDirtyPolicyAdditionalRules,
            policyloadSeqnoNotes = policyloadSeqnoNotes,
            procAttrCurrentResults = procAttrCurrentResults,
            notes = notes,
            statusAbi = snapshot.statusAbi.copy(notes = statusAbiNotes),
        )
    }

    private fun SelinuxContextValiditySnapshot.applyEntry(
        key: String,
        value: String,
    ): SelinuxContextValiditySnapshot {
        return when (key) {
            "APP_ZYGOTE_MOUNT" -> copy(appZygoteMount = AppZygoteMountPayloadCodec.decode(value.decodeValue()))
            "SIDTAB_SNAPSHOT" -> copy(sidtab = SelinuxSidtabPayloadCodec.decode(value.decodeValue()))
            "AVAILABLE" -> copy(available = value.asBool())
            "PROBE_ATTEMPTED" -> copy(probeAttempted = value.asBool())
            "CARRIER_CONTEXT" -> copy(carrierContext = value.decodeValue())
            "CARRIER_MATCHES_EXPECTED" -> copy(carrierMatchesExpected = value.asBool())
            "SELINUX_ENABLED" -> copy(selinuxEnabled = value.asNullableBool())
            "SELINUX_ENFORCED" -> copy(selinuxEnforced = value.asNullableBool())
            "PID_CONTEXT_MATCHES_CURRENT" -> copy(pidContextMatchesCurrent = value.asNullableBool())
            "PROC_SELF_CONTEXT_MATCHES_CURRENT" -> copy(procSelfContextMatchesCurrent = value.asNullableBool())
            "DYNTRANSITION_CHECK_PASSED" -> copy(dyntransitionCheckPassed = value.asNullableBool())
            "CARRIER_CONTROL_VALID" -> copy(carrierControlValid = value.asNullableBool())
            "NEGATIVE_CONTROL_REJECTED" -> copy(negativeControlRejected = value.asNullableBool())
            "FILE_CONTROL_VALID" -> copy(fileControlValid = value.asNullableBool())
            "FILE_NEGATIVE_CONTROL_REJECTED" -> copy(fileNegativeControlRejected = value.asNullableBool())
            "ORACLE_CONTROLS_PASSED" -> copy(oracleControlsPassed = value.asBool())
            "KSU_RESULTS_STABLE" -> copy(ksuResultsStable = value.asBool())
            "KSU_TIMING_BATCH_DIFFERENCES_NS" ->
                copy(ksuTimingBatchDifferencesNs = value.asTimingBatches())
            "KSU_PROC_ATTR_TIMING_BATCH_DIFFERENCES_NS" ->
                copy(ksuProcAttrTimingBatchDifferencesNs = value.asTimingBatches())
            "XXKSU_FD_REUSE_RAW" -> copy(xxksuFdReuseRaw = value.decodeValue())
            "XXKSU_ACCESS_TAIL_RAW" -> copy(xxksuAccessTailRaw = value.decodeValue())
            "SOCKET_CONTEXT_RAW" -> copy(socketContextRaw = value.decodeValue())
            "QUERY_METHOD" -> copy(queryMethod = value.decodeValue())
            "KSU_DOMAIN_VALID" -> copy(ksuDomainValid = value.asNullableBool())
            "KSU_FILE_VALID" -> copy(ksuFileValid = value.asNullableBool())
            "BIT_PAIR" -> copy(bitPair = value.decodeValue())
            "DIRTY_POLICY_AVAILABLE" -> copy(dirtyPolicyAvailable = value.asBool())
            "DIRTY_POLICY_PROBE_ATTEMPTED" -> copy(dirtyPolicyProbeAttempted = value.asBool())
            "DIRTY_POLICY_CARRIER_CONTEXT" -> copy(dirtyPolicyCarrierContext = value.decodeValue())
            "DIRTY_POLICY_CARRIER_MATCHES_EXPECTED" -> copy(dirtyPolicyCarrierMatchesExpected = value.asBool())
            "DIRTY_POLICY_CONTROLS_PASSED" -> copy(dirtyPolicyControlsPassed = value.asBool())
            "DIRTY_POLICY_STABLE" -> copy(dirtyPolicyStable = value.asBool())
            "DIRTY_POLICY_QUERY_METHOD" -> copy(dirtyPolicyQueryMethod = value.decodeValue())
            "DIRTY_POLICY_ACCESS_CONTROL_ALLOWED" -> copy(dirtyPolicyAccessControlAllowed = value.asNullableBool())
            "DIRTY_POLICY_NEGATIVE_CONTROL_REJECTED" -> copy(dirtyPolicyNegativeControlRejected = value.asNullableBool())
            "DIRTY_POLICY_SYSTEM_SERVER_EXECMEM_ALLOWED" -> copy(dirtyPolicySystemServerExecmemAllowed = value.asNullableBool())
            "DIRTY_POLICY_FSCK_SYS_ADMIN_ALLOWED" -> copy(dirtyPolicyFsckSysAdminAllowed = value.asNullableBool())
            "DIRTY_POLICY_SHELL_SU_TRANSITION_ALLOWED" -> copy(dirtyPolicyShellSuTransitionAllowed = value.asNullableBool())
            "DIRTY_POLICY_ADBD_ADBROOT_BINDER_CALL_ALLOWED" -> copy(dirtyPolicyAdbdAdbrootBinderCallAllowed = value.asNullableBool())
            "DIRTY_POLICY_MAGISK_BINDER_CALL_ALLOWED" -> copy(dirtyPolicyMagiskBinderCallAllowed = value.asNullableBool())
            "DIRTY_POLICY_KSU_FILE_READ_ALLOWED" -> copy(dirtyPolicyKsuFileReadAllowed = value.asNullableBool())
            "DIRTY_POLICY_LSPOSED_FILE_READ_ALLOWED" -> copy(dirtyPolicyLsposedFileReadAllowed = value.asNullableBool())
            "DIRTY_POLICY_MAGISK_DROIDSPACESD_TRANSITION_ALLOWED" -> copy(dirtyPolicyMagiskDroidspacesdTransitionAllowed = value.asNullableBool())
            "DIRTY_POLICY_SU_DROIDSPACESD_TRANSITION_ALLOWED" -> copy(dirtyPolicySuDroidspacesdTransitionAllowed = value.asNullableBool())
            "DIRTY_POLICY_SYSTEM_SERVER_DROIDSPACESD_BINDER_CALL_ALLOWED" -> copy(dirtyPolicySystemServerDroidspacesdBinderCallAllowed = value.asNullableBool())
            "DIRTY_POLICY_MSD_APP_DAEMON_CONNECT_ALLOWED" -> copy(dirtyPolicyMsdAppDaemonConnectAllowed = value.asNullableBool())
            "DIRTY_POLICY_MSD_DAEMON_SELF_CONNECT_ALLOWED" -> copy(dirtyPolicyMsdDaemonSelfConnectAllowed = value.asNullableBool())
            "DIRTY_POLICY_MSD_DAEMON_SELINUXFS_READ_ALLOWED" -> copy(dirtyPolicyMsdDaemonSelinuxfsReadAllowed = value.asNullableBool())
            "DIRTY_POLICY_MSD_DAEMON_CONFIGFS_DIR_SEARCH_ALLOWED" -> copy(dirtyPolicyMsdDaemonConfigfsDirSearchAllowed = value.asNullableBool())
            "DIRTY_POLICY_MSD_DAEMON_CONFIGFS_FILE_WRITE_ALLOWED" -> copy(dirtyPolicyMsdDaemonConfigfsFileWriteAllowed = value.asNullableBool())
            "DIRTY_POLICY_XPOSED_DATA_FILE_READ_ALLOWED" -> copy(dirtyPolicyXposedDataFileReadAllowed = value.asNullableBool())
            "DIRTY_POLICY_ZYGOTE_ADB_DATA_SEARCH_ALLOWED" -> copy(dirtyPolicyZygoteAdbDataSearchAllowed = value.asNullableBool())
            "DIRTY_POLICY_FAILURE_REASON" -> copy(dirtyPolicyFailureReason = value.decodeValue())
            "JAVA_DIRTY_POLICY_AVAILABLE" -> copy(javaDirtyPolicyAvailable = value.asBool())
            "JAVA_DIRTY_POLICY_PROBE_ATTEMPTED" -> copy(javaDirtyPolicyProbeAttempted = value.asBool())
            "JAVA_DIRTY_POLICY_CARRIER_CONTEXT" -> copy(javaDirtyPolicyCarrierContext = value.decodeValue())
            "JAVA_DIRTY_POLICY_CARRIER_MATCHES_EXPECTED" -> copy(javaDirtyPolicyCarrierMatchesExpected = value.asBool())
            "JAVA_DIRTY_POLICY_CONTROLS_PASSED" -> copy(javaDirtyPolicyControlsPassed = value.asBool())
            "JAVA_DIRTY_POLICY_STABLE" -> copy(javaDirtyPolicyStable = value.asBool())
            "JAVA_DIRTY_POLICY_QUERY_METHOD" -> copy(javaDirtyPolicyQueryMethod = value.decodeValue())
            "JAVA_DIRTY_POLICY_ACCESS_CONTROL_ALLOWED" -> copy(javaDirtyPolicyAccessControlAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_NEGATIVE_CONTROL_REJECTED" -> copy(javaDirtyPolicyNegativeControlRejected = value.asNullableBool())
            "JAVA_DIRTY_POLICY_SYSTEM_SERVER_EXECMEM_ALLOWED" -> copy(javaDirtyPolicySystemServerExecmemAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_FSCK_SYS_ADMIN_ALLOWED" -> copy(javaDirtyPolicyFsckSysAdminAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_SHELL_SU_TRANSITION_ALLOWED" -> copy(javaDirtyPolicyShellSuTransitionAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_ADBD_ADBROOT_BINDER_CALL_ALLOWED" -> copy(javaDirtyPolicyAdbdAdbrootBinderCallAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_MAGISK_BINDER_CALL_ALLOWED" -> copy(javaDirtyPolicyMagiskBinderCallAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_KSU_FILE_READ_ALLOWED" -> copy(javaDirtyPolicyKsuFileReadAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_LSPOSED_FILE_READ_ALLOWED" -> copy(javaDirtyPolicyLsposedFileReadAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_MAGISK_DROIDSPACESD_TRANSITION_ALLOWED" -> copy(javaDirtyPolicyMagiskDroidspacesdTransitionAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_SU_DROIDSPACESD_TRANSITION_ALLOWED" -> copy(javaDirtyPolicySuDroidspacesdTransitionAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_SYSTEM_SERVER_DROIDSPACESD_BINDER_CALL_ALLOWED" -> copy(javaDirtyPolicySystemServerDroidspacesdBinderCallAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_MSD_APP_DAEMON_CONNECT_ALLOWED" -> copy(javaDirtyPolicyMsdAppDaemonConnectAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_MSD_DAEMON_SELF_CONNECT_ALLOWED" -> copy(javaDirtyPolicyMsdDaemonSelfConnectAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_MSD_DAEMON_SELINUXFS_READ_ALLOWED" -> copy(javaDirtyPolicyMsdDaemonSelinuxfsReadAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_MSD_DAEMON_CONFIGFS_DIR_SEARCH_ALLOWED" -> copy(javaDirtyPolicyMsdDaemonConfigfsDirSearchAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_MSD_DAEMON_CONFIGFS_FILE_WRITE_ALLOWED" -> copy(javaDirtyPolicyMsdDaemonConfigfsFileWriteAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_XPOSED_DATA_FILE_READ_ALLOWED" -> copy(javaDirtyPolicyXposedDataFileReadAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_ZYGOTE_ADB_DATA_SEARCH_ALLOWED" -> copy(javaDirtyPolicyZygoteAdbDataSearchAllowed = value.asNullableBool())
            "JAVA_DIRTY_POLICY_FAILURE_REASON" -> copy(javaDirtyPolicyFailureReason = value.decodeValue())
            "POLICYLOAD_SEQNO_AVAILABLE" -> copy(policyloadSeqnoAvailable = value.asBool())
            "POLICYLOAD_SEQNO_PROBE_ATTEMPTED" -> copy(policyloadSeqnoProbeAttempted = value.asBool())
            "POLICYLOAD_SEQNO_STATE" -> copy(policyloadSeqnoState = value.decodeValue())
            "POLICYLOAD_SEQNO_CARRIER_CONTEXT" -> copy(policyloadSeqnoCarrierContext = value.decodeValue())
            "POLICYLOAD_SEQNO_STATUS_SEQUENCE" -> copy(policyloadSeqnoStatusSequence = value.toLongOrNull())
            "POLICYLOAD_SEQNO_STATUS_POLICYLOAD" -> copy(policyloadSeqnoStatusPolicyload = value.toLongOrNull())
            "POLICYLOAD_SEQNO_ACCESS_SEQNO" -> copy(policyloadSeqnoAccessSeqno = value.toLongOrNull())
            "POLICYLOAD_SEQNO_PROCESS_CLASS" -> copy(policyloadSeqnoProcessClass = value.toIntOrNull())
            "POLICYLOAD_SEQNO_FAILURE_REASON" -> copy(policyloadSeqnoFailureReason = value.decodeValue())
            "DIRTY_SEPOLICY_RAW" -> copy(dirtySepolicyRaw = SelinuxDirtySepolicyRawCodec.decode(value.decodeValue()))
            "PROC_ATTR_CURRENT_PROBE_ATTEMPTED" -> copy(procAttrCurrentProbeAttempted = value.asBool())
            "PROC_ATTR_CURRENT_FAILURE_REASON" -> copy(procAttrCurrentFailureReason = value.decodeValue())
            "APP_ZYGOTE_AVC_LOOKUP" -> copy(avcLookup = SelinuxAvcLookupPayloadCodec.decode(value.decodeValue()))
            "STATUS_ABI_ATTEMPTED" -> copy(statusAbi = statusAbi.copy(attempted = value.asBool()))
            "STATUS_ABI_STATE" -> copy(
                statusAbi = statusAbi.copy(
                    state = SelinuxStatusAbiState.entries.firstOrNull { it.name == value.decodeValue() }
                        ?: SelinuxStatusAbiState.INCONCLUSIVE,
                ),
            )
            "STATUS_ABI_VIOLATED" -> copy(
                statusAbi = statusAbi.copy(
                    violatedRequests = value.decodeValue().split(',')
                        .mapNotNull { name ->
                            SelinuxStatusAbiRequestKind.entries.firstOrNull { it.name == name.trim() }
                        },
                ),
            )
            "STATUS_ABI_PAGE_SIZE" -> copy(statusAbi = statusAbi.copy(pageSize = value.toLongOrNull()))
            "STATUS_ABI_FAILURE_REASON" -> copy(statusAbi = statusAbi.copy(failureReason = value.decodeValue()))
            "FAILURE_REASON" -> copy(failureReason = value.decodeValue())
            else -> this
        }
    }

    private fun String.asBool(): Boolean = NativePayloadCodec.decodeFlag(this)

    private fun String.asTimingBatches(): List<Long> =
        split(',').map { it.toLongOrNull() ?: return emptyList() }

    private fun String.asNullableBool(): Boolean? {
        if (isBlank() || equals("unknown", ignoreCase = true)) {
            return null
        }
        return asBool()
    }

    private fun String.decodeValue(): String = NativePayloadCodec.decodeValue(this)

    private external fun nativeCollectContextValiditySnapshotInternal(allowAccessChecks: Boolean): String

    private external fun nativeCloseProcessLocalAvc()

    public companion object {
        @Volatile
        private var preloadedRawData: String? = null

        private val nativeLoaded: Boolean
            get() = DuckDetectorNativeLibrary.isLoaded

        @JvmStatic
        public val isNativeLibraryLoaded: Boolean
            get() = nativeLoaded

        /** [allowAccessChecks]: whether selinux_check_access may run, as decided by the status page probe. */
        @JvmStatic
        public fun nativeCollectContextValiditySnapshot(allowAccessChecks: Boolean): String {
            return SelinuxContextValidityBridge().nativeCollectContextValiditySnapshotInternal(allowAccessChecks)
        }

        @JvmStatic
        public fun closeProcessLocalAvc() {
            if (nativeLoaded) {
                runCatching { SelinuxContextValidityBridge().nativeCloseProcessLocalAvc() }
            }
        }

        @JvmStatic
        public fun setPreloadedRawData(raw: String) {
            preloadedRawData = raw
        }

        @JvmStatic
        internal fun consumePreloadedRawDataForCarrier(): String? {
            return consumePreloadedRawData()
        }

        @JvmStatic
        internal fun clearPreloadedRawDataForTests() {
            preloadedRawData = null
        }

        private fun consumePreloadedRawData(): String? {
            val raw = preloadedRawData
            preloadedRawData = null
            return raw
        }
    }
}
