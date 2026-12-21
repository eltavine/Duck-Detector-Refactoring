// SPDX-License-Identifier: Apache-2.0
#include "lsposed/probes/heap_keyword_matcher.h"

#include <cassert>
#include <string>

using duckdetector::lsposed::find_identifiers;
using duckdetector::lsposed::find_keyword;

int main() {
    // Null and empty boundary checks.
    assert(!find_keyword(nullptr, 0U).has_value());
    assert(!find_keyword("", 0U).has_value());
    assert(find_identifiers(nullptr, 0U).empty());

    // Stage 3 additions: dev.duck.bypass, DuckBypassModule, BaselineRaw.
    {
        const std::string sample = "prefix dev.duck.bypass.DuckBypassModule suffix";
        const auto hit = find_keyword(sample.data(), sample.size());
        assert(hit.has_value());
        assert(hit->keyword == "dev.duck.bypass");
        assert(hit->related_identifier == "dev.duck.bypass.duckbypassmodule");

        const auto ids = find_identifiers(sample.data(), sample.size());
        assert(ids.size() == 1U);
        assert(ids[0].related_identifier == "dev.duck.bypass.duckbypassmodule");
    }
    {
        const std::string sample("\0\x01" "DuckBypassModule\0", 19U);
        const auto hit = find_keyword(sample.data(), sample.size());
        assert(hit.has_value());
        assert(hit->keyword == "duckbypassmodule");
    }
    {
        const std::string sample = "cached Snapshot BaselineRaw v1";
        const auto hit = find_keyword(sample.data(), sample.size());
        assert(hit.has_value());
        assert(hit->keyword == "baselineraw");
    }

    // Negative controls: ordinary DuckDetector symbols must not match.
    {
        const std::string sample = "tv.danmaku.bili,io.github.lsposed.disableflagsecure,com.example.app";
        const auto hit = find_keyword(sample.data(), sample.size());
        assert(hit.has_value());
        assert(hit->keyword == "lsposed");
        assert(hit->related_identifier.empty());
        assert(hit->surrounding_token == "io.github.lsposed.disableflagsecure");
    }
    {
        const std::string sample = "lsposed\0";
        const auto hit = find_keyword(sample.data(), sample.size());
        assert(hit.has_value());
        assert(hit->surrounding_token == "lsposed");
    }
    {
        const std::string clean = "com.eltavine.duckdetector.core.evidence.DetectorStatus baseline";
        assert(!find_keyword(clean.data(), clean.size()).has_value());
        assert(find_identifiers(clean.data(), clean.size()).empty());
    }
    return 0;
}
