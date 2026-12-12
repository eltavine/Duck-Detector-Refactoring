// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "zygisk/common/types.h"

namespace duckdetector::zygisk::atexit {

    using TableState = AtexitTableState;

    struct Entry {
        uintptr_t function = 0;
        uintptr_t argument = 0;
        uintptr_t dso = 0;

        bool empty() const { return function == 0 && argument == 0 && dso == 0; }
    };

    struct Table {
        TableState state = TableState::kNotCollected;
        uintptr_t pointer = 0;
        size_t extracted_entries = 0;
        size_t capacity = 0;
        uint64_t total_appends = 0;
        size_t page_size = 0;
        std::string detail;
        std::vector<Entry> entries;
    };

    struct Evidence {
        bool bounded = false;
        bool dense_clearing = false;
        bool metadata_drift = false;
        size_t boundary = 0;
        size_t null_entries = 0;
        size_t anchored_gaps = 0;
        size_t anonymous_callbacks = 0;
        size_t unmapped_callbacks = 0;
        size_t unresolved_callbacks = 0;
        std::vector<Trace> traces;
    };

    const char *state_name(TableState state);
    bool verify_tampered_table_layout(const Table &table, const std::vector<MapEntry> &maps);
    Table read_table(const std::vector<MapEntry> &maps);
    Evidence interpret_table(const std::vector<Entry> &entries, const std::vector<MapEntry> &maps);
    bool apply_metadata_drift(const Table &table, const std::vector<MapEntry> &stable_maps, Evidence &evidence);
    void apply_unmapped_callbacks(
            const Table &table,
            const std::vector<MapEntry> &before_maps,
            const std::vector<MapEntry> &after_maps,
            const std::vector<MapEntry> &stable_maps,
            Evidence &evidence
    );

}  // namespace duckdetector::zygisk::atexit
