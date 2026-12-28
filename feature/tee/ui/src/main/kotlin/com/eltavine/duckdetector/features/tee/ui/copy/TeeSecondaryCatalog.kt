/*
 * Copyright 2026 Duck Apps Contributor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.eltavine.duckdetector.features.tee.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSecondaryCopyKey
import com.eltavine.duckdetector.features.tee.ui.R

/** Secondary dialog resources reuse the feature's already-translated legacy string ids. */
internal fun secondaryCatalog(): AndroidCopyCatalog =
    producerBind(TeeSecondaryCopyKey.entries) { key ->
        when (key) {
            TeeSecondaryCopyKey.DETAILS_TITLE -> CopyEntry.Text(R.string.tee_details_title)
            TeeSecondaryCopyKey.DETAILS_SUMMARY -> CopyEntry.Text(R.string.tee_details_summary)
            TeeSecondaryCopyKey.SNAPSHOT_TITLE -> CopyEntry.Text(R.string.tee_details_snapshot_title)
            TeeSecondaryCopyKey.SNAPSHOT_SUMMARY -> CopyEntry.Text(R.string.tee_details_snapshot_summary)
            TeeSecondaryCopyKey.METRIC_LINES -> CopyEntry.Text(R.string.tee_details_metric_lines)
            TeeSecondaryCopyKey.METRIC_CERTIFICATES -> CopyEntry.Text(R.string.tee_details_metric_certificates)
            TeeSecondaryCopyKey.NO_EXPORT -> CopyEntry.Text(R.string.tee_details_no_export)
            TeeSecondaryCopyKey.NO_EXPORT_SUMMARY -> CopyEntry.Text(R.string.tee_details_no_export_summary)
            TeeSecondaryCopyKey.NO_EXPORT_SUMMARY_SHORT -> CopyEntry.Text(R.string.tee_details_no_export_summary_short)
            TeeSecondaryCopyKey.REPORT_BODY -> CopyEntry.Text(R.string.tee_details_report_body)
            TeeSecondaryCopyKey.REPORT_BODY_SUMMARY -> CopyEntry.Text(R.string.tee_details_report_body_summary)
            TeeSecondaryCopyKey.REPORT_BODY_SUMMARY_SELECTABLE -> CopyEntry.Text(R.string.tee_details_report_body_summary_selectable)
            TeeSecondaryCopyKey.SECTION_OVERVIEW -> CopyEntry.Text(R.string.tee_details_section_overview)
            TeeSecondaryCopyKey.SECTION_REPORT -> CopyEntry.Text(R.string.tee_details_section_report)
            TeeSecondaryCopyKey.CERTIFICATES_SUMMARY -> CopyEntry.Text(R.string.tee_certificate_chain_summary)
            TeeSecondaryCopyKey.CERTIFICATES_NONE_AVAILABLE -> CopyEntry.Text(R.string.tee_certificate_none_available)
            TeeSecondaryCopyKey.CERTIFICATES_NONE_AVAILABLE_SUMMARY -> CopyEntry.Text(R.string.tee_certificate_none_available_summary)
            TeeSecondaryCopyKey.CERTIFICATES_NONE -> CopyEntry.Text(R.string.tee_certificate_none)
            TeeSecondaryCopyKey.CERTIFICATES_CHAIN_OVERVIEW -> CopyEntry.Text(R.string.tee_certificate_chain_overview)
            TeeSecondaryCopyKey.CERTIFICATES_CHAIN_ORDER -> CopyEntry.Text(R.string.tee_certificate_chain_order)
            TeeSecondaryCopyKey.CERTIFICATES_CHAIN_ORDER_LEAF_ROOT -> CopyEntry.Text(R.string.tee_certificate_chain_order_leaf_root)
            TeeSecondaryCopyKey.CERTIFICATES_COUNT -> CopyEntry.Text(R.string.tee_certificate_count)
            TeeSecondaryCopyKey.CERTIFICATES_LEAF -> CopyEntry.Text(R.string.tee_certificate_leaf)
            TeeSecondaryCopyKey.CERTIFICATES_ROOT -> CopyEntry.Text(R.string.tee_certificate_root)
            TeeSecondaryCopyKey.CERTIFICATE_SECTION_IDENTITY -> CopyEntry.Text(R.string.tee_certificate_section_identity)
            TeeSecondaryCopyKey.CERTIFICATE_SECTION_CRYPTO -> CopyEntry.Text(R.string.tee_certificate_section_crypto)
            TeeSecondaryCopyKey.CERTIFICATE_SECTION_VALIDITY -> CopyEntry.Text(R.string.tee_certificate_section_validity)
            TeeSecondaryCopyKey.CERTIFICATE_FIELD_SUBJECT -> CopyEntry.Text(R.string.tee_certificate_field_subject)
            TeeSecondaryCopyKey.CERTIFICATE_FIELD_ISSUER -> CopyEntry.Text(R.string.tee_certificate_field_issuer)
            TeeSecondaryCopyKey.CERTIFICATE_FIELD_SERIAL_NUMBER -> CopyEntry.Text(R.string.tee_certificate_field_serial_number)
            TeeSecondaryCopyKey.CERTIFICATE_FIELD_PUBLIC_KEY -> CopyEntry.Text(R.string.tee_certificate_field_public_key)
            TeeSecondaryCopyKey.CERTIFICATE_FIELD_SIGNATURE_ALGORITHM -> CopyEntry.Text(R.string.tee_certificate_field_signature_algorithm)
            TeeSecondaryCopyKey.CERTIFICATE_FIELD_ACTIVE_WINDOW -> CopyEntry.Text(R.string.tee_certificate_field_active_window)
            TeeSecondaryCopyKey.CERTIFICATE_ACTIVE_WINDOW_VALUE -> CopyEntry.Text(R.string.tee_certificate_active_window_value)
            TeeSecondaryCopyKey.DIALOG_CLOSE -> CopyEntry.Text(R.string.tee_dialog_close)
        }
    }
