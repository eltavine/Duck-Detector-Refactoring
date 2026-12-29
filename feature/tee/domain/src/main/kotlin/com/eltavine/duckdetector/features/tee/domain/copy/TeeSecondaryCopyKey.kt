/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.tee.domain.copy

/**
 * Secondary dialogs and the certificate inspector. Each key binds an existing feature-local
 * translated resource, preserving every shipped locale while removing direct resource reads
 * from the Compose surfaces.
 */
enum class TeeSecondaryCopyKey(override val resourceName: String) : TeeCopyKey {
    DETAILS_TITLE("tee_details_title"),
    DETAILS_SUMMARY("tee_details_summary"),
    SNAPSHOT_TITLE("tee_details_snapshot_title"),
    SNAPSHOT_SUMMARY("tee_details_snapshot_summary"),
    METRIC_LINES("tee_details_metric_lines"),
    METRIC_CERTIFICATES("tee_details_metric_certificates"),
    NO_EXPORT("tee_details_no_export"),
    NO_EXPORT_SUMMARY("tee_details_no_export_summary"),
    NO_EXPORT_SUMMARY_SHORT("tee_details_no_export_summary_short"),
    REPORT_BODY("tee_details_report_body"),
    REPORT_BODY_SUMMARY("tee_details_report_body_summary"),
    REPORT_BODY_SUMMARY_SELECTABLE("tee_details_report_body_summary_selectable"),
    SECTION_OVERVIEW("tee_details_section_overview"),
    SECTION_REPORT("tee_details_section_report"),
    CERTIFICATES_SUMMARY("tee_certificate_chain_summary"),
    CERTIFICATES_NONE_AVAILABLE("tee_certificate_none_available"),
    CERTIFICATES_NONE_AVAILABLE_SUMMARY("tee_certificate_none_available_summary"),
    CERTIFICATES_NONE("tee_certificate_none"),
    CERTIFICATES_CHAIN_OVERVIEW("tee_certificate_chain_overview"),
    CERTIFICATES_CHAIN_ORDER("tee_certificate_chain_order"),
    CERTIFICATES_CHAIN_ORDER_LEAF_ROOT("tee_certificate_chain_order_leaf_root"),
    CERTIFICATES_COUNT("tee_certificate_count"),
    CERTIFICATES_LEAF("tee_certificate_leaf"),
    CERTIFICATES_ROOT("tee_certificate_root"),
    CERTIFICATE_SECTION_IDENTITY("tee_certificate_section_identity"),
    CERTIFICATE_SECTION_CRYPTO("tee_certificate_section_crypto"),
    CERTIFICATE_SECTION_VALIDITY("tee_certificate_section_validity"),
    CERTIFICATE_FIELD_SUBJECT("tee_certificate_field_subject"),
    CERTIFICATE_FIELD_ISSUER("tee_certificate_field_issuer"),
    CERTIFICATE_FIELD_SERIAL_NUMBER("tee_certificate_field_serial_number"),
    CERTIFICATE_FIELD_PUBLIC_KEY("tee_certificate_field_public_key"),
    CERTIFICATE_FIELD_SIGNATURE_ALGORITHM("tee_certificate_field_signature_algorithm"),
    CERTIFICATE_FIELD_ACTIVE_WINDOW("tee_certificate_field_active_window"),
    CERTIFICATE_ACTIVE_WINDOW_VALUE("tee_certificate_active_window_value"),
    DIALOG_CLOSE("tee_dialog_close"),
}
