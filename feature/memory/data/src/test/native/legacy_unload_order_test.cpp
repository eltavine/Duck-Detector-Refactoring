#include "memory/detectors/legacy_unload_order.h"
#include <cassert>
#include <vector>
using namespace duckdetector::memory;
int main() {
    const std::vector<uintptr_t> pages{0x1000};
    const std::vector<UnloadOrderEntry> normal{
        {0x1010, "/system/lib64/libbase.so"},
        {0x1110, "/system/lib64/libandroid.so"},
        {0x1210, "/system/lib64/libsoundpool.so"},
    };
    const auto good = compare_nativetest_unload_order(pages, 0x100, normal);
    assert(good.verdict == UnloadOrderVerdict::kMatch);
    const std::vector<UnloadOrderEntry> gap{
        {0x1010, "/system/lib64/libbase.so"},
        {0x1310, "/system/lib64/libandroid.so"},
        {0x1410, "/system/lib64/libsoundpool.so"},
    };
    const auto bad = compare_nativetest_unload_order(pages, 0x100, gap);
    assert(bad.verdict == UnloadOrderVerdict::kMismatch);
    assert(bad.index == 1 && bad.expected == 0x1110 && bad.actual == 0x1310);
    // Original first-page mismatch is recorded as error 996, not bit4.
    const std::vector<UnloadOrderEntry> wrong_first{{0x1110, "/system/lib64/libbase.so"}};
    assert(compare_nativetest_unload_order(pages, 0x100, wrong_first).verdict ==
           UnloadOrderVerdict::kUnavailable);
    assert(compare_nativetest_unload_order(pages, 0x100, {{0x1010,"/system/lib64/libbase.so"}}).verdict ==
           UnloadOrderVerdict::kPartial);
    // Do not scan later modules once both early-loading sentinels are observed.
    auto after_boundary = normal;
    after_boundary.push_back({0x7000, "/data/app/evil.so"});
    assert(compare_nativetest_unload_order(pages, 0x100, after_boundary).verdict ==
           UnloadOrderVerdict::kMatch);
}
