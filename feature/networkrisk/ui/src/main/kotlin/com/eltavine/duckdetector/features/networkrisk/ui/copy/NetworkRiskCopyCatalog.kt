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

package com.eltavine.duckdetector.features.networkrisk.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.networkrisk.presentation.copy.NetworkRiskCopyKey
import com.eltavine.duckdetector.features.networkrisk.ui.R

/** Binds every Network Risk copy key to one of the feature's own Android resources. */
val NetworkRiskCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.from(NetworkRiskCopyKey.entries) { key ->
    when (key) {
        NetworkRiskCopyKey.TITLE -> CopyEntry.Text(R.string.networkrisk_copy_title)
        NetworkRiskCopyKey.SUBTITLE -> CopyEntry.Text(R.string.networkrisk_copy_subtitle)
        NetworkRiskCopyKey.VERDICT_LOADING -> CopyEntry.Text(R.string.networkrisk_copy_verdict_loading)
        NetworkRiskCopyKey.VERDICT_FAILED -> CopyEntry.Text(R.string.networkrisk_copy_verdict_failed)
        NetworkRiskCopyKey.VERDICT_WARNING_INCOMPLETE ->
            CopyEntry.Text(R.string.networkrisk_copy_verdict_warning_incomplete)
        NetworkRiskCopyKey.VERDICT_WARNING_CHANGED ->
            CopyEntry.Text(R.string.networkrisk_copy_verdict_warning_changed)
        NetworkRiskCopyKey.VERDICT_WARNING -> CopyEntry.Text(R.string.networkrisk_copy_verdict_warning)
        NetworkRiskCopyKey.VERDICT_INCOMPLETE ->
            CopyEntry.Text(R.string.networkrisk_copy_verdict_incomplete)
        NetworkRiskCopyKey.VERDICT_CHANGED -> CopyEntry.Text(R.string.networkrisk_copy_verdict_changed)
        NetworkRiskCopyKey.VERDICT_COLLECTED ->
            CopyEntry.Text(R.string.networkrisk_copy_verdict_collected)
        NetworkRiskCopyKey.SUMMARY_LOADING -> CopyEntry.Text(R.string.networkrisk_copy_summary_loading)
        NetworkRiskCopyKey.SUMMARY_FAILED -> CopyEntry.Text(R.string.networkrisk_copy_summary_failed)
        NetworkRiskCopyKey.SUMMARY_READY -> CopyEntry.Text(R.string.networkrisk_copy_summary_ready)
        NetworkRiskCopyKey.SUMMARY_READY_INCOMPLETE ->
            CopyEntry.Text(R.string.networkrisk_copy_summary_ready_incomplete)

        NetworkRiskCopyKey.STATE_OBSERVED -> CopyEntry.Text(R.string.networkrisk_copy_state_observed)
        NetworkRiskCopyKey.STATE_NOT_OBSERVED ->
            CopyEntry.Text(R.string.networkrisk_copy_state_not_observed)
        NetworkRiskCopyKey.STATE_UNAVAILABLE ->
            CopyEntry.Text(R.string.networkrisk_copy_state_unavailable)
        NetworkRiskCopyKey.STATE_PERMISSION_LIMITED ->
            CopyEntry.Text(R.string.networkrisk_copy_state_permission_limited)
        NetworkRiskCopyKey.STATE_UNSUPPORTED ->
            CopyEntry.Text(R.string.networkrisk_copy_state_unsupported)
        NetworkRiskCopyKey.STATE_INCONCLUSIVE ->
            CopyEntry.Text(R.string.networkrisk_copy_state_inconclusive)
        NetworkRiskCopyKey.VALUE_UNKNOWN -> CopyEntry.Text(R.string.networkrisk_copy_value_unknown)
        NetworkRiskCopyKey.VALUE_UNKNOWN_LOWER ->
            CopyEntry.Text(R.string.networkrisk_copy_value_unknown_lower)
        NetworkRiskCopyKey.VALUE_DISABLED -> CopyEntry.Text(R.string.networkrisk_copy_value_disabled)
        NetworkRiskCopyKey.VALUE_REPEATED_SAMPLE ->
            CopyEntry.Text(R.string.networkrisk_copy_value_repeated_sample)
        NetworkRiskCopyKey.VALUE_UNNAMED_INTERFACE ->
            CopyEntry.Text(R.string.networkrisk_copy_value_unnamed_interface)
        NetworkRiskCopyKey.VALUE_ALIGNED -> CopyEntry.Text(R.string.networkrisk_copy_value_aligned)
        NetworkRiskCopyKey.VALUE_VIEWS_DIFFER ->
            CopyEntry.Text(R.string.networkrisk_copy_value_views_differ)
        NetworkRiskCopyKey.VALUE_NOT_COMPARABLE_PAC ->
            CopyEntry.Text(R.string.networkrisk_copy_value_not_comparable_pac)
        NetworkRiskCopyKey.VALUE_NOT_COMPARABLE_SOURCE ->
            CopyEntry.Text(R.string.networkrisk_copy_value_not_comparable_source)

        NetworkRiskCopyKey.FAILURE_ACCESS_DENIED ->
            CopyEntry.Text(R.string.networkrisk_copy_failure_access_denied)
        NetworkRiskCopyKey.FAILURE_PLATFORM_FAILURE ->
            CopyEntry.Text(R.string.networkrisk_copy_failure_platform_failure)
        NetworkRiskCopyKey.FAILURE_DISAPPEARED ->
            CopyEntry.Text(R.string.networkrisk_copy_failure_disappeared)
        NetworkRiskCopyKey.FAILURE_READ_LIMIT ->
            CopyEntry.Text(R.string.networkrisk_copy_failure_read_limit)
        NetworkRiskCopyKey.FAILURE_INVALID_METADATA ->
            CopyEntry.Text(R.string.networkrisk_copy_failure_invalid_metadata)
        NetworkRiskCopyKey.FAILURE_NOT_EVALUATED ->
            CopyEntry.Text(R.string.networkrisk_copy_failure_not_evaluated)

        NetworkRiskCopyKey.PROXY_PAC -> CopyEntry.Text(R.string.networkrisk_copy_proxy_pac)
        NetworkRiskCopyKey.PROXY_STATIC -> CopyEntry.Text(R.string.networkrisk_copy_proxy_static)
        NetworkRiskCopyKey.EXCLUSION_COUNT ->
            CopyEntry.Plural(R.plurals.networkrisk_copy_exclusion_count)
        NetworkRiskCopyKey.ROUTE_SUMMARY ->
            CopyEntry.Plural(R.plurals.networkrisk_copy_route_summary)
        NetworkRiskCopyKey.CLIENT_PACKAGE_MATCH_COUNT ->
            CopyEntry.Plural(R.plurals.networkrisk_copy_client_package_match_count)
        NetworkRiskCopyKey.VISIBLE_NETWORKS_VALUE ->
            CopyEntry.Plural(R.plurals.networkrisk_copy_visible_networks_value)
        NetworkRiskCopyKey.VALUE_WITH_LOCAL_HANDLE ->
            CopyEntry.Text(R.string.networkrisk_copy_value_with_local_handle)
        NetworkRiskCopyKey.TRANSPORTS_VALUE ->
            CopyEntry.Text(R.string.networkrisk_copy_transports_value)
        NetworkRiskCopyKey.INTERFACE_VALUE ->
            CopyEntry.Text(R.string.networkrisk_copy_interface_value)
        NetworkRiskCopyKey.JVM_PROXY_VALUE ->
            CopyEntry.Text(R.string.networkrisk_copy_jvm_proxy_value)

        NetworkRiskCopyKey.ROLE_CALLER_DEFAULT ->
            CopyEntry.Text(R.string.networkrisk_copy_role_caller_default)
        NetworkRiskCopyKey.ROLE_PROCESS_BOUND ->
            CopyEntry.Text(R.string.networkrisk_copy_role_process_bound)
        NetworkRiskCopyKey.ROLE_OTHER_VISIBLE ->
            CopyEntry.Text(R.string.networkrisk_copy_role_other_visible)
        NetworkRiskCopyKey.ROLES_CALLER_DEFAULT_PROCESS_BOUND ->
            CopyEntry.Text(R.string.networkrisk_copy_roles_caller_default_process_bound)

        NetworkRiskCopyKey.SECTION_NETWORKS ->
            CopyEntry.Text(R.string.networkrisk_copy_section_networks)
        NetworkRiskCopyKey.SECTION_PROXY -> CopyEntry.Text(R.string.networkrisk_copy_section_proxy)
        NetworkRiskCopyKey.SECTION_CLIENTS ->
            CopyEntry.Text(R.string.networkrisk_copy_section_clients)
        NetworkRiskCopyKey.SECTION_MODULES ->
            CopyEntry.Text(R.string.networkrisk_copy_section_modules)
        NetworkRiskCopyKey.SECTION_SCAN -> CopyEntry.Text(R.string.networkrisk_copy_section_scan)

        NetworkRiskCopyKey.FACT_VPN_TRANSPORT ->
            CopyEntry.Text(R.string.networkrisk_copy_fact_vpn_transport)
        NetworkRiskCopyKey.FACT_VPN_TRANSPORT_DETAIL ->
            CopyEntry.Text(R.string.networkrisk_copy_fact_vpn_transport_detail)
        NetworkRiskCopyKey.FACT_HTTP_PROXY ->
            CopyEntry.Text(R.string.networkrisk_copy_fact_http_proxy)
        NetworkRiskCopyKey.FACT_HTTP_PROXY_DETAIL ->
            CopyEntry.Text(R.string.networkrisk_copy_fact_http_proxy_detail)
        NetworkRiskCopyKey.FACT_CLIENT_PACKAGES ->
            CopyEntry.Text(R.string.networkrisk_copy_fact_client_packages)
        NetworkRiskCopyKey.FACT_CLIENT_PACKAGES_DETAIL ->
            CopyEntry.Text(R.string.networkrisk_copy_fact_client_packages_detail)
        NetworkRiskCopyKey.FACT_ACTIVE_TESTS ->
            CopyEntry.Text(R.string.networkrisk_copy_fact_active_tests)
        NetworkRiskCopyKey.FACT_ACTIVE_TESTS_DETAIL ->
            CopyEntry.Text(R.string.networkrisk_copy_fact_active_tests_detail)

        NetworkRiskCopyKey.ROW_CALLER_DEFAULT_NETWORK ->
            CopyEntry.Text(R.string.networkrisk_copy_row_caller_default_network)
        NetworkRiskCopyKey.ROW_PROCESS_BINDING ->
            CopyEntry.Text(R.string.networkrisk_copy_row_process_binding)
        NetworkRiskCopyKey.ROW_VISIBLE_NETWORKS ->
            CopyEntry.Text(R.string.networkrisk_copy_row_visible_networks)
        NetworkRiskCopyKey.ROW_NETWORK_TRANSPORTS ->
            CopyEntry.Text(R.string.networkrisk_copy_row_network_transports)
        NetworkRiskCopyKey.ROW_NETWORK_INTERFACE ->
            CopyEntry.Text(R.string.networkrisk_copy_row_network_interface)
        NetworkRiskCopyKey.ROW_DEFAULT_HTTP_PROXY ->
            CopyEntry.Text(R.string.networkrisk_copy_row_default_http_proxy)
        NetworkRiskCopyKey.ROW_JVM_HTTP_PROXY ->
            CopyEntry.Text(R.string.networkrisk_copy_row_jvm_http_proxy)
        NetworkRiskCopyKey.ROW_PROXY_SOURCE_CROSS_CHECK ->
            CopyEntry.Text(R.string.networkrisk_copy_row_proxy_source_cross_check)
        NetworkRiskCopyKey.ROW_NETWORK_LINK_PROXY ->
            CopyEntry.Text(R.string.networkrisk_copy_row_network_link_proxy)
        NetworkRiskCopyKey.ROW_NETWORK_PRIVATE_DNS ->
            CopyEntry.Text(R.string.networkrisk_copy_row_network_private_dns)
        NetworkRiskCopyKey.ROW_PACKAGE_VISIBILITY ->
            CopyEntry.Text(R.string.networkrisk_copy_row_package_visibility)
        NetworkRiskCopyKey.MODULE_NAME_BOX4MAGISK ->
            CopyEntry.Text(R.string.networkrisk_copy_module_name_box4magisk)
        NetworkRiskCopyKey.MODULE_NAME_BOX_FOR_ROOT ->
            CopyEntry.Text(R.string.networkrisk_copy_module_name_box_for_root)
        NetworkRiskCopyKey.ROW_MODULE_DEPLOYMENT_TRACE ->
            CopyEntry.Text(R.string.networkrisk_copy_row_module_deployment_trace)
        NetworkRiskCopyKey.ROW_MODULE_SERVICE_RESPONSE ->
            CopyEntry.Text(R.string.networkrisk_copy_row_module_service_response)
        NetworkRiskCopyKey.ROW_MODULE_TRAFFIC_EFFECT ->
            CopyEntry.Text(R.string.networkrisk_copy_row_module_traffic_effect)
        NetworkRiskCopyKey.ROW_SAMPLE_CONSISTENCY ->
            CopyEntry.Text(R.string.networkrisk_copy_row_sample_consistency)
        NetworkRiskCopyKey.ROW_ACTIVE_TESTS ->
            CopyEntry.Text(R.string.networkrisk_copy_row_active_tests)
        NetworkRiskCopyKey.ROW_ROUTING_COVERAGE ->
            CopyEntry.Text(R.string.networkrisk_copy_row_routing_coverage)
        NetworkRiskCopyKey.ROW_EXPORT_PRIVACY ->
            CopyEntry.Text(R.string.networkrisk_copy_row_export_privacy)

        NetworkRiskCopyKey.DETAIL_CALLER_DEFAULT_NETWORK ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_caller_default_network)
        NetworkRiskCopyKey.DETAIL_PROCESS_BINDING ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_process_binding)
        NetworkRiskCopyKey.DETAIL_VISIBLE_NETWORKS ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_visible_networks)
        NetworkRiskCopyKey.DETAIL_NETWORK_TRANSPORTS ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_network_transports)
        NetworkRiskCopyKey.DETAIL_NETWORK_INTERFACE ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_network_interface)
        NetworkRiskCopyKey.DETAIL_DEFAULT_HTTP_PROXY ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_default_http_proxy)
        NetworkRiskCopyKey.DETAIL_JVM_HTTP_PROXY ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_jvm_http_proxy)
        NetworkRiskCopyKey.DETAIL_PROXY_SOURCE_CROSS_CHECK ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_proxy_source_cross_check)
        NetworkRiskCopyKey.DETAIL_NETWORK_LINK_PROXY ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_network_link_proxy)
        NetworkRiskCopyKey.DETAIL_PRIVATE_DNS ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_private_dns)
        NetworkRiskCopyKey.DETAIL_PACKAGE_VISIBILITY ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_package_visibility)
        NetworkRiskCopyKey.IDENTITY_SIGNATURE_VERIFIED ->
            CopyEntry.Text(R.string.networkrisk_copy_identity_signature_verified)
        NetworkRiskCopyKey.IDENTITY_UNVERIFIED ->
            CopyEntry.Text(R.string.networkrisk_copy_identity_unverified)
        NetworkRiskCopyKey.DETAIL_CLIENT ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_client)
        NetworkRiskCopyKey.DETAIL_MODULE_DEPLOYMENT ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_module_deployment)
        NetworkRiskCopyKey.DETAIL_MODULE_SERVICE ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_module_service)
        NetworkRiskCopyKey.DETAIL_MODULE_TRAFFIC ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_module_traffic)
        NetworkRiskCopyKey.SAMPLE_CONSISTENCY_DETAIL ->
            CopyEntry.Plural(R.plurals.networkrisk_copy_sample_consistency_detail)
        NetworkRiskCopyKey.DETAIL_ACTIVE_TESTS ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_active_tests)
        NetworkRiskCopyKey.DETAIL_ROUTING_COVERAGE ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_routing_coverage)
        NetworkRiskCopyKey.DETAIL_EXPORT_PRIVACY ->
            CopyEntry.Text(R.string.networkrisk_copy_detail_export_privacy)
    }
}
