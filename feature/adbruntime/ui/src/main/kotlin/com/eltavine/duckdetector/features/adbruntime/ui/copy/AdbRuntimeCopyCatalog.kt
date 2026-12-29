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

package com.eltavine.duckdetector.features.adbruntime.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.adbruntime.presentation.copy.AdbRuntimeCopyKey
import com.eltavine.duckdetector.features.adbruntime.ui.R

/** Binds every ADB Runtime copy key to one of the feature's own Android resources. */
val AdbRuntimeCopyCatalog: AndroidCopyCatalog =
    AndroidCopyCatalog.from(AdbRuntimeCopyKey.entries) { key ->
        when (key) {
            AdbRuntimeCopyKey.SECTION_INCONSISTENCIES -> text(R.string.adbruntime_copy_section_inconsistencies)
            AdbRuntimeCopyKey.SECTION_IMPACT -> text(R.string.adbruntime_copy_section_impact)
            AdbRuntimeCopyKey.SECTION_DETECTION_METHODS -> text(R.string.adbruntime_copy_section_detection_methods)
            AdbRuntimeCopyKey.SECTION_SCAN_SUMMARY -> text(R.string.adbruntime_copy_section_scan_summary)
            AdbRuntimeCopyKey.TITLE -> text(R.string.adbruntime_copy_title)
            AdbRuntimeCopyKey.SUBTITLE -> text(R.string.adbruntime_copy_subtitle)
            AdbRuntimeCopyKey.VERDICT_SCANNING -> text(R.string.adbruntime_copy_verdict_scanning)
            AdbRuntimeCopyKey.VERDICT_SCAN_FAILED -> text(R.string.adbruntime_copy_verdict_scan_failed)
            AdbRuntimeCopyKey.VERDICT_ADB_ENABLED -> text(R.string.adbruntime_copy_verdict_adb_enabled)
            AdbRuntimeCopyKey.VERDICT_NOT_EVALUATED -> text(R.string.adbruntime_copy_verdict_not_evaluated)
            AdbRuntimeCopyKey.VERDICT_CONSISTENT -> text(R.string.adbruntime_copy_verdict_consistent)
            AdbRuntimeCopyKey.SUMMARY_LOADING -> text(R.string.adbruntime_copy_summary_loading)
            AdbRuntimeCopyKey.SUMMARY_FAILED -> text(R.string.adbruntime_copy_summary_failed)
            AdbRuntimeCopyKey.SUMMARY_FINDINGS -> text(R.string.adbruntime_copy_summary_findings)
            AdbRuntimeCopyKey.SUMMARY_ACTIVE -> text(R.string.adbruntime_copy_summary_active)
            AdbRuntimeCopyKey.SUMMARY_UNPROBED -> text(R.string.adbruntime_copy_summary_unprobed)
            AdbRuntimeCopyKey.SUMMARY_CLEAN -> text(R.string.adbruntime_copy_summary_clean)
            AdbRuntimeCopyKey.FACT_ADB -> text(R.string.adbruntime_copy_fact_adb)
            AdbRuntimeCopyKey.FACT_CONTRADICTIONS -> text(R.string.adbruntime_copy_fact_contradictions)
            AdbRuntimeCopyKey.FACT_USB -> text(R.string.adbruntime_copy_fact_usb)
            AdbRuntimeCopyKey.FACT_NETWORK -> text(R.string.adbruntime_copy_fact_network)
            AdbRuntimeCopyKey.VALUE_PENDING -> text(R.string.adbruntime_copy_value_pending)
            AdbRuntimeCopyKey.VALUE_UNAVAILABLE -> text(R.string.adbruntime_copy_value_unavailable)
            AdbRuntimeCopyKey.VALUE_FAILED -> text(R.string.adbruntime_copy_value_failed)
            AdbRuntimeCopyKey.VALUE_ACTIVE -> text(R.string.adbruntime_copy_value_active)
            AdbRuntimeCopyKey.VALUE_NOT_OBSERVED -> text(R.string.adbruntime_copy_value_not_observed)
            AdbRuntimeCopyKey.VALUE_ENABLED -> text(R.string.adbruntime_copy_value_enabled)
            AdbRuntimeCopyKey.VALUE_DISABLED -> text(R.string.adbruntime_copy_value_disabled)
            AdbRuntimeCopyKey.VALUE_ABSENT -> text(R.string.adbruntime_copy_value_absent)
            AdbRuntimeCopyKey.VALUE_PRESENT -> text(R.string.adbruntime_copy_value_present)
            AdbRuntimeCopyKey.VALUE_NOT_OBSERVABLE -> text(R.string.adbruntime_copy_value_not_observable)
            AdbRuntimeCopyKey.VALUE_PERMISSION_REQUIRED -> text(R.string.adbruntime_copy_value_permission_required)
            AdbRuntimeCopyKey.VALUE_NOT_PROBED -> text(R.string.adbruntime_copy_value_not_probed)
            AdbRuntimeCopyKey.VALUE_NO_FUNCTIONS -> text(R.string.adbruntime_copy_value_no_functions)
            AdbRuntimeCopyKey.VALUE_CONTEXT_COLLECTED -> text(R.string.adbruntime_copy_value_context_collected)
            AdbRuntimeCopyKey.VALUE_PERSISTENT_CONTRADICTION -> text(R.string.adbruntime_copy_value_persistent_contradiction)
            AdbRuntimeCopyKey.VALUE_NO_CONTRADICTION_ESTABLISHED -> text(R.string.adbruntime_copy_value_no_contradiction_established)
            AdbRuntimeCopyKey.VALUE_NOT_ESTABLISHED -> text(R.string.adbruntime_copy_value_not_established)
            AdbRuntimeCopyKey.VALUE_CONFIRMED -> text(R.string.adbruntime_copy_value_confirmed)
            AdbRuntimeCopyKey.VALUE_NOT_CONFIRMED -> text(R.string.adbruntime_copy_value_not_confirmed)
            AdbRuntimeCopyKey.VALUE_UNAVAILABLE_LOWER -> text(R.string.adbruntime_copy_value_unavailable_lower)
            AdbRuntimeCopyKey.VALUE_PERMISSION_REQUIRED_LOWER -> text(R.string.adbruntime_copy_value_permission_required_lower)
            AdbRuntimeCopyKey.VALUE_NOT_PROBED_LOWER -> text(R.string.adbruntime_copy_value_not_probed_lower)
            AdbRuntimeCopyKey.VALUE_PRESENT_INIT_STOPPED -> text(R.string.adbruntime_copy_value_present_init_stopped)
            AdbRuntimeCopyKey.VALUE_PRESENT_LABEL_DENIED -> text(R.string.adbruntime_copy_value_present_label_denied)
            AdbRuntimeCopyKey.VALUE_LOCAL_ADB_SERVICE -> text(R.string.adbruntime_copy_value_local_adb_service)
            AdbRuntimeCopyKey.VALUE_LOCAL_WIRELESS_TLS -> text(R.string.adbruntime_copy_value_local_wireless_tls)
            AdbRuntimeCopyKey.VALUE_LOCAL_LEGACY_TCP -> text(R.string.adbruntime_copy_value_local_legacy_tcp)
            AdbRuntimeCopyKey.VALUE_CONTRADICTION -> text(R.string.adbruntime_copy_value_contradiction)
            AdbRuntimeCopyKey.LABEL_LEGACY_ADB -> text(R.string.adbruntime_copy_label_legacy_adb)
            AdbRuntimeCopyKey.LABEL_TLS_CONNECT -> text(R.string.adbruntime_copy_label_tls_connect)
            AdbRuntimeCopyKey.LABEL_RESPONSE_AUTH_TOKEN -> text(R.string.adbruntime_copy_label_response_auth_token)
            AdbRuntimeCopyKey.LABEL_RESPONSE_CONNECT -> text(R.string.adbruntime_copy_label_response_connect)
            AdbRuntimeCopyKey.LABEL_RESPONSE_START_TLS -> text(R.string.adbruntime_copy_label_response_start_tls)
            AdbRuntimeCopyKey.LABEL_FINDING_PROTOCOL -> text(R.string.adbruntime_copy_label_finding_protocol)
            AdbRuntimeCopyKey.LABEL_FINDING_INIT_SOCKET -> text(R.string.adbruntime_copy_label_finding_init_socket)
            AdbRuntimeCopyKey.LABEL_FINDING_JDWP -> text(R.string.adbruntime_copy_label_finding_jdwp)
            AdbRuntimeCopyKey.DETAIL_FINDING_PROTOCOL_ENDPOINT -> text(R.string.adbruntime_copy_detail_finding_protocol_endpoint)
            AdbRuntimeCopyKey.DETAIL_FINDING_PROTOCOL_UNCONFIRMED -> text(R.string.adbruntime_copy_detail_finding_protocol_unconfirmed)
            AdbRuntimeCopyKey.DETAIL_FINDING_INIT_SOCKET -> text(R.string.adbruntime_copy_detail_finding_init_socket)
            AdbRuntimeCopyKey.DETAIL_FINDING_JDWP_SOCKET -> text(R.string.adbruntime_copy_detail_finding_jdwp_socket)
            AdbRuntimeCopyKey.ROW_SCAN -> text(R.string.adbruntime_copy_row_scan)
            AdbRuntimeCopyKey.ROW_PROBE -> text(R.string.adbruntime_copy_row_probe)
            AdbRuntimeCopyKey.ROW_PLATFORM_API -> text(R.string.adbruntime_copy_row_platform_api)
            AdbRuntimeCopyKey.ROW_DEBUGGING_RESTRICTED -> text(R.string.adbruntime_copy_row_debugging_restricted)
            AdbRuntimeCopyKey.ROW_TEST_HARNESS_MODE -> text(R.string.adbruntime_copy_row_test_harness_mode)
            AdbRuntimeCopyKey.ROW_USB_DEBUGGING_SETTING -> text(R.string.adbruntime_copy_row_usb_debugging_setting)
            AdbRuntimeCopyKey.ROW_WIRELESS_DEBUGGING_SETTING -> text(R.string.adbruntime_copy_row_wireless_debugging_setting)
            AdbRuntimeCopyKey.ROW_INIT_SVC_ADBD -> text(R.string.adbruntime_copy_row_init_svc_adbd)
            AdbRuntimeCopyKey.ROW_INIT_SOCKET -> text(R.string.adbruntime_copy_row_init_socket)
            AdbRuntimeCopyKey.ROW_JDWP_CONTROL_SOCKET -> text(R.string.adbruntime_copy_row_jdwp_control_socket)
            AdbRuntimeCopyKey.ROW_USB_RUNTIME -> text(R.string.adbruntime_copy_row_usb_runtime)
            AdbRuntimeCopyKey.ROW_ADB_MDNS -> text(R.string.adbruntime_copy_row_adb_mdns)
            AdbRuntimeCopyKey.ROW_SYS_USB_STATE -> text(R.string.adbruntime_copy_row_sys_usb_state)
            AdbRuntimeCopyKey.ROW_SETTINGS_POLICY -> text(R.string.adbruntime_copy_row_settings_policy)
            AdbRuntimeCopyKey.ROW_ADB_PROTOCOL_VS_INIT -> text(R.string.adbruntime_copy_row_adb_protocol_vs_init)
            AdbRuntimeCopyKey.ROW_INTERPRETATION -> text(R.string.adbruntime_copy_row_interpretation)
            AdbRuntimeCopyKey.DETAIL_SETTING_QUALIFIER -> text(R.string.adbruntime_copy_detail_setting_qualifier)
            AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_STOPPED -> text(R.string.adbruntime_copy_detail_init_socket_stopped)
            AdbRuntimeCopyKey.DETAIL_USB_RUNTIME -> text(R.string.adbruntime_copy_detail_usb_runtime)
            AdbRuntimeCopyKey.DETAIL_USB_RUNTIME_WITH_RAW -> text(R.string.adbruntime_copy_detail_usb_runtime_with_raw)
            AdbRuntimeCopyKey.DETAIL_MDNS_ENDPOINT -> text(R.string.adbruntime_copy_detail_mdns_endpoint)
            AdbRuntimeCopyKey.DETAIL_MDNS_PERMISSION -> text(R.string.adbruntime_copy_detail_mdns_permission)
            AdbRuntimeCopyKey.DETAIL_PROTOCOL_RAW -> text(R.string.adbruntime_copy_detail_protocol_raw)
            AdbRuntimeCopyKey.DETAIL_METHOD_SETTINGS -> text(R.string.adbruntime_copy_detail_method_settings)
            AdbRuntimeCopyKey.DETAIL_IMPACT_INCOMPLETE -> text(R.string.adbruntime_copy_detail_impact_incomplete)
            AdbRuntimeCopyKey.DETAIL_IMPACT_FINDINGS -> text(R.string.adbruntime_copy_detail_impact_findings)
            AdbRuntimeCopyKey.DETAIL_IMPACT_ACTIVE -> text(R.string.adbruntime_copy_detail_impact_active)
            AdbRuntimeCopyKey.DETAIL_IMPACT_CAUTION -> text(R.string.adbruntime_copy_detail_impact_caution)
            AdbRuntimeCopyKey.VERDICT_CONTRADICTIONS -> plural(R.plurals.adbruntime_copy_verdict_contradictions)
            AdbRuntimeCopyKey.METHOD_PROTOCOL_SUMMARY -> plural(R.plurals.adbruntime_copy_method_protocol_summary)
            AdbRuntimeCopyKey.DETAIL_USB_BROADCAST_UNAVAILABLE -> text(R.string.adbruntime_copy_detail_usb_broadcast_unavailable)
            AdbRuntimeCopyKey.DETAIL_USB_NO_STICKY_BROADCAST -> text(R.string.adbruntime_copy_detail_usb_no_sticky_broadcast)
            AdbRuntimeCopyKey.DETAIL_MDNS_NSD_UNAVAILABLE -> text(R.string.adbruntime_copy_detail_mdns_nsd_unavailable)
            AdbRuntimeCopyKey.DETAIL_MDNS_BROWSE_FAILED -> text(R.string.adbruntime_copy_detail_mdns_browse_failed)
            AdbRuntimeCopyKey.DETAIL_MDNS_BROWSE_FAILED_NO_REASON -> text(R.string.adbruntime_copy_detail_mdns_browse_failed_no_reason)
            AdbRuntimeCopyKey.DETAIL_MDNS_DISCOVERY_START_FAILED -> text(R.string.adbruntime_copy_detail_mdns_discovery_start_failed)
            AdbRuntimeCopyKey.DETAIL_MDNS_RESOLVE_FAILED_CODE -> text(R.string.adbruntime_copy_detail_mdns_resolve_failed_code)
            AdbRuntimeCopyKey.DETAIL_MDNS_RESOLVE_FAILED_MESSAGE -> text(R.string.adbruntime_copy_detail_mdns_resolve_failed_message)
            AdbRuntimeCopyKey.DETAIL_MDNS_RESOLVE_FAILED_NO_REASON -> text(R.string.adbruntime_copy_detail_mdns_resolve_failed_no_reason)
            AdbRuntimeCopyKey.DETAIL_MDNS_NO_LOCAL_SINGLE -> text(R.string.adbruntime_copy_detail_mdns_no_local_single)
            AdbRuntimeCopyKey.DETAIL_MDNS_NO_LOCAL_MULTIPLE -> text(R.string.adbruntime_copy_detail_mdns_no_local_multiple)
            AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_PRESENT -> text(R.string.adbruntime_copy_detail_init_socket_present)
            AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_PRESENT_DENIED -> text(R.string.adbruntime_copy_detail_init_socket_present_denied)
            AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_ABSENT -> text(R.string.adbruntime_copy_detail_init_socket_absent)
            AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_DIRECTORY_DENIED -> text(R.string.adbruntime_copy_detail_init_socket_directory_denied)
            AdbRuntimeCopyKey.DETAIL_INIT_SOCKET_UNKNOWN -> text(R.string.adbruntime_copy_detail_init_socket_unknown)
            AdbRuntimeCopyKey.DETAIL_PROTOCOL_INVALID_ENDPOINT -> text(R.string.adbruntime_copy_detail_protocol_invalid_endpoint)
            AdbRuntimeCopyKey.DETAIL_PROTOCOL_TIMEOUT -> text(R.string.adbruntime_copy_detail_protocol_timeout)
            AdbRuntimeCopyKey.DETAIL_PROTOCOL_CLOSED_EARLY -> text(R.string.adbruntime_copy_detail_protocol_closed_early)
            AdbRuntimeCopyKey.DETAIL_PROTOCOL_INCOMPLETE_HANDSHAKE -> text(R.string.adbruntime_copy_detail_protocol_incomplete_handshake)
            AdbRuntimeCopyKey.DETAIL_PROTOCOL_PROBE_UNAVAILABLE -> text(R.string.adbruntime_copy_detail_protocol_probe_unavailable)
            AdbRuntimeCopyKey.DETAIL_PROTOCOL_INVALID_HEADER -> text(R.string.adbruntime_copy_detail_protocol_invalid_header)
            AdbRuntimeCopyKey.DETAIL_PROTOCOL_INVALID_CHECKSUM -> text(R.string.adbruntime_copy_detail_protocol_invalid_checksum)
            AdbRuntimeCopyKey.DETAIL_PROTOCOL_AUTH_TOKEN_RESPONSE -> text(R.string.adbruntime_copy_detail_protocol_auth_token_response)
            AdbRuntimeCopyKey.DETAIL_PROTOCOL_CONNECT_RESPONSE -> text(R.string.adbruntime_copy_detail_protocol_connect_response)
            AdbRuntimeCopyKey.DETAIL_PROTOCOL_START_TLS_RESPONSE -> text(R.string.adbruntime_copy_detail_protocol_start_tls_response)
            AdbRuntimeCopyKey.DETAIL_PROTOCOL_UNEXPECTED_PACKET -> text(R.string.adbruntime_copy_detail_protocol_unexpected_packet)
            AdbRuntimeCopyKey.DETAIL_NO_OBSERVABLE_SOURCE -> text(R.string.adbruntime_copy_detail_no_observable_source)
        }
    }

private fun text(resourceId: Int): CopyEntry = CopyEntry.Text(resourceId)

private fun plural(resourceId: Int): CopyEntry = CopyEntry.Plural(resourceId)
