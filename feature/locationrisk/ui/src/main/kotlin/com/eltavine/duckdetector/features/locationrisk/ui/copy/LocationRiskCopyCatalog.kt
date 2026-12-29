package com.eltavine.duckdetector.features.locationrisk.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.locationrisk.presentation.copy.LocationRiskCopyKey
import com.eltavine.duckdetector.features.locationrisk.ui.R

/** Binds every location-risk copy key to one of the feature's own Android resources. */
val LocationRiskCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.from(LocationRiskCopyKey.entries) { key ->
    when (key) {
        LocationRiskCopyKey.TITLE -> CopyEntry.Text(R.string.locationrisk_copy_title)
        LocationRiskCopyKey.SUBTITLE -> CopyEntry.Text(R.string.locationrisk_copy_subtitle)
        LocationRiskCopyKey.VERDICT_LOADING -> CopyEntry.Text(R.string.locationrisk_copy_verdict_loading)
        LocationRiskCopyKey.VERDICT_FAILED -> CopyEntry.Text(R.string.locationrisk_copy_verdict_failed)
        LocationRiskCopyKey.VERDICT_CONTRACT_MISMATCH ->
            CopyEntry.Text(R.string.locationrisk_copy_verdict_contract_mismatch)
        LocationRiskCopyKey.VERDICT_CACHED_MOCK ->
            CopyEntry.Text(R.string.locationrisk_copy_verdict_cached_mock)
        LocationRiskCopyKey.VERDICT_REFERENCE_PACKAGE ->
            CopyEntry.Text(R.string.locationrisk_copy_verdict_reference_package)
        LocationRiskCopyKey.VERDICT_PARTIAL -> CopyEntry.Text(R.string.locationrisk_copy_verdict_partial)
        LocationRiskCopyKey.VERDICT_NO_MISMATCH ->
            CopyEntry.Text(R.string.locationrisk_copy_verdict_no_mismatch)
        LocationRiskCopyKey.VERDICT_NOT_EVALUATED ->
            CopyEntry.Text(R.string.locationrisk_copy_verdict_not_evaluated)
        LocationRiskCopyKey.SUMMARY_FAILED -> CopyEntry.Text(R.string.locationrisk_copy_summary_failed)
        LocationRiskCopyKey.SUMMARY_WARNING -> CopyEntry.Text(R.string.locationrisk_copy_summary_warning)
        LocationRiskCopyKey.LABEL_FACT_LOCAL_CONTRACTS ->
            CopyEntry.Text(R.string.locationrisk_copy_label_fact_local_contracts)
        LocationRiskCopyKey.LABEL_FACT_CACHED_MOCK_MARKS ->
            CopyEntry.Text(R.string.locationrisk_copy_label_fact_cached_mock_marks)
        LocationRiskCopyKey.LABEL_FACT_REFERENCE_PACKAGE ->
            CopyEntry.Text(R.string.locationrisk_copy_label_fact_reference_package)
        LocationRiskCopyKey.LABEL_FACT_CACHE_ACCESS ->
            CopyEntry.Text(R.string.locationrisk_copy_label_fact_cache_access)
        LocationRiskCopyKey.DETAIL_CONTRACTS -> CopyEntry.Text(R.string.locationrisk_copy_detail_contracts)
        LocationRiskCopyKey.DETAIL_CACHED_MOCK_MARKS ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_cached_mock_marks)
        LocationRiskCopyKey.DETAIL_REFERENCE_PACKAGE ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_reference_package)
        LocationRiskCopyKey.DETAIL_CACHE_ACCESS ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_cache_access)
        LocationRiskCopyKey.STATE_OBSERVED -> CopyEntry.Text(R.string.locationrisk_copy_state_observed)
        LocationRiskCopyKey.STATE_NOT_OBSERVED ->
            CopyEntry.Text(R.string.locationrisk_copy_state_not_observed)
        LocationRiskCopyKey.STATE_UNAVAILABLE -> CopyEntry.Text(R.string.locationrisk_copy_state_unavailable)
        LocationRiskCopyKey.STATE_PERMISSION_LIMITED ->
            CopyEntry.Text(R.string.locationrisk_copy_state_permission_limited)
        LocationRiskCopyKey.STATE_UNSUPPORTED -> CopyEntry.Text(R.string.locationrisk_copy_state_unsupported)
        LocationRiskCopyKey.STATE_INCONCLUSIVE ->
            CopyEntry.Text(R.string.locationrisk_copy_state_inconclusive)
        LocationRiskCopyKey.SECTION_CONTRACTS ->
            CopyEntry.Text(R.string.locationrisk_copy_section_contracts)
        LocationRiskCopyKey.SECTION_CACHE -> CopyEntry.Text(R.string.locationrisk_copy_section_cache)
        LocationRiskCopyKey.SECTION_PACKAGE -> CopyEntry.Text(R.string.locationrisk_copy_section_package)
        LocationRiskCopyKey.SECTION_SCOPE -> CopyEntry.Text(R.string.locationrisk_copy_section_scope)
        LocationRiskCopyKey.LABEL_CONTRACT_VALUES ->
            CopyEntry.Text(R.string.locationrisk_copy_label_contract_values)
        LocationRiskCopyKey.LABEL_CONTRACT_OPTIONAL_FIELDS ->
            CopyEntry.Text(R.string.locationrisk_copy_label_contract_optional_fields)
        LocationRiskCopyKey.LABEL_CONTRACT_RESET ->
            CopyEntry.Text(R.string.locationrisk_copy_label_contract_reset)
        LocationRiskCopyKey.LABEL_CONTRACT_MOCK_FLAG ->
            CopyEntry.Text(R.string.locationrisk_copy_label_contract_mock_flag)
        LocationRiskCopyKey.DETAIL_SYNTHETIC -> CopyEntry.Text(R.string.locationrisk_copy_detail_synthetic)
        LocationRiskCopyKey.VALUE_NONE -> CopyEntry.Text(R.string.locationrisk_copy_value_none)
        LocationRiskCopyKey.DETAIL_SETMOCK -> CopyEntry.Text(R.string.locationrisk_copy_detail_setmock)
        LocationRiskCopyKey.DETAIL_SPACE_PREFIX ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_space_prefix)
        LocationRiskCopyKey.DETAIL_COMPOSE_THREE ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_compose_three)
        LocationRiskCopyKey.DETAIL_FAILURE_ACCESS_DENIED ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_failure_access_denied)
        LocationRiskCopyKey.DETAIL_FAILURE_PLATFORM ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_failure_platform)
        LocationRiskCopyKey.DETAIL_FAILURE_PROVIDER_ABSENT ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_failure_provider_absent)
        LocationRiskCopyKey.DETAIL_FAILURE_NO_CACHE ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_failure_no_cache)
        LocationRiskCopyKey.DETAIL_FAILURE_DISABLED_BY_USER ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_failure_disabled_by_user)
        LocationRiskCopyKey.LABEL_CACHE_COLLECTION ->
            CopyEntry.Text(R.string.locationrisk_copy_label_cache_collection)
        LocationRiskCopyKey.ROW_SAMPLE_MOCK_MARKER ->
            CopyEntry.Text(R.string.locationrisk_copy_row_sample_mock_marker)
        LocationRiskCopyKey.ROW_SAMPLE_FRESHNESS ->
            CopyEntry.Text(R.string.locationrisk_copy_row_sample_freshness)
        LocationRiskCopyKey.PROVIDER_GPS -> CopyEntry.Text(R.string.locationrisk_copy_provider_gps)
        LocationRiskCopyKey.PROVIDER_NETWORK -> CopyEntry.Text(R.string.locationrisk_copy_provider_network)
        LocationRiskCopyKey.PROVIDER_PASSIVE -> CopyEntry.Text(R.string.locationrisk_copy_provider_passive)
        LocationRiskCopyKey.PERMISSION_NONE -> CopyEntry.Text(R.string.locationrisk_copy_permission_none)
        LocationRiskCopyKey.PERMISSION_APPROXIMATE ->
            CopyEntry.Text(R.string.locationrisk_copy_permission_approximate)
        LocationRiskCopyKey.PERMISSION_PRECISE ->
            CopyEntry.Text(R.string.locationrisk_copy_permission_precise)
        LocationRiskCopyKey.SWITCH_ON -> CopyEntry.Text(R.string.locationrisk_copy_switch_on)
        LocationRiskCopyKey.SWITCH_OFF -> CopyEntry.Text(R.string.locationrisk_copy_switch_off)
        LocationRiskCopyKey.SWITCH_UNKNOWN -> CopyEntry.Text(R.string.locationrisk_copy_switch_unknown)
        LocationRiskCopyKey.AGE_RECENT -> CopyEntry.Text(R.string.locationrisk_copy_age_recent)
        LocationRiskCopyKey.AGE_STALE -> CopyEntry.Text(R.string.locationrisk_copy_age_stale)
        LocationRiskCopyKey.AGE_FUTURE -> CopyEntry.Text(R.string.locationrisk_copy_age_future)
        LocationRiskCopyKey.AGE_UNKNOWN -> CopyEntry.Text(R.string.locationrisk_copy_age_unknown)
        LocationRiskCopyKey.VALUE_NOT_SAMPLED ->
            CopyEntry.Text(R.string.locationrisk_copy_value_not_sampled)
        LocationRiskCopyKey.DETAIL_CACHE_COLLECTION ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_cache_collection)
        LocationRiskCopyKey.DETAIL_SAMPLE -> CopyEntry.Text(R.string.locationrisk_copy_detail_sample)
        LocationRiskCopyKey.DETAIL_FRESHNESS -> CopyEntry.Text(R.string.locationrisk_copy_detail_freshness)
        LocationRiskCopyKey.LABEL_VIRTUAL_LOCATION_PACKAGE ->
            CopyEntry.Text(R.string.locationrisk_copy_label_virtual_location_package)
        LocationRiskCopyKey.LABEL_PACKAGE_VISIBILITY ->
            CopyEntry.Text(R.string.locationrisk_copy_label_package_visibility)
        LocationRiskCopyKey.DETAIL_VIRTUAL_LOCATION_PACKAGE ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_virtual_location_package)
        LocationRiskCopyKey.DETAIL_PACKAGE_VISIBILITY ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_package_visibility)
        LocationRiskCopyKey.LABEL_OBSERVATION_BOUNDARY ->
            CopyEntry.Text(R.string.locationrisk_copy_label_observation_boundary)
        LocationRiskCopyKey.LABEL_LEGITIMATE_CONTEXTS ->
            CopyEntry.Text(R.string.locationrisk_copy_label_legitimate_contexts)
        LocationRiskCopyKey.LABEL_DATA_BUDGET ->
            CopyEntry.Text(R.string.locationrisk_copy_label_data_budget)
        LocationRiskCopyKey.DETAIL_OBSERVATION_BOUNDARY ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_observation_boundary)
        LocationRiskCopyKey.DETAIL_LEGITIMATE_CONTEXTS ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_legitimate_contexts)
        LocationRiskCopyKey.DETAIL_DATA_BUDGET ->
            CopyEntry.Text(R.string.locationrisk_copy_detail_data_budget)
    }
}
