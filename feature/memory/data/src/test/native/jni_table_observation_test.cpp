// SPDX-License-Identifier: Apache-2.0
#include "memory/detectors/jni_table_observation.h"
#include <array>
#include <cassert>

using namespace duckdetector::memory;
int main() {
    std::array<uintptr_t, 233> envTable{};
    std::array<uintptr_t, 8> vmTable{};
    const auto envAddress = reinterpret_cast<uintptr_t>(envTable.data());
    const auto vmAddress = reinterpret_cast<uintptr_t>(vmTable.data());
    auto *env = reinterpret_cast<JNIEnv *>(const_cast<uintptr_t *>(&envAddress));
    auto *vm = reinterpret_cast<JavaVM *>(const_cast<uintptr_t *>(&vmAddress));
    auto region = [](const void *base, size_t size, const char *path) {
        MapEntry map{};
        map.start = reinterpret_cast<uintptr_t>(base);
        map.end = map.start + size;
        map.readable = true;
        map.path = path;
        return map;
    };
    const char *art = "/apex/com.android.art/lib64/libart.so";
    std::vector<MapEntry> maps = {
        region(env, sizeof(envAddress), ""), region(vm, sizeof(vmAddress), ""),
        region(vmTable.data(), sizeof(vmTable), art), region(envTable.data(), sizeof(envTable), art),
        region(reinterpret_cast<void *>(0x5000), 64, art),
        region(reinterpret_cast<void *>(0x6000), 64, "/vendor/lib64/driver.so"),
    };
    maps[4].executable = maps[5].executable = true;
    for (size_t i = 4; i < envTable.size(); ++i) envTable[i] = 0x5000;
    for (size_t i = 3; i < vmTable.size(); ++i) vmTable[i] = 0x5000;
    auto run = [&] { return observe_jni_tables(env, vm, maps); };
    auto baseline = run();
    assert(baseline.severity == FindingSeverity::kLow);
    assert(baseline.detail.find("229/229") != std::string::npos);
    assert(baseline.detail.find("5/5") != std::string::npos);
    envTable.back() = 0x6000;
    maps[3].writable = true;
    assert(run().severity == FindingSeverity::kLow);
    assert(run().detail.find("#232=vendor") != std::string::npos);
    maps[5].path = "/data/app/example/base.apk";
    assert(run().severity == FindingSeverity::kMedium);
    maps[5].path = "";
    assert(run().severity == FindingSeverity::kMedium);
    maps[5].path = art;
    maps[5].executable = false;
    assert(run().severity == FindingSeverity::kMedium);
    envTable.back() = 0;
    assert(run().coverage == FindingCoverage::kIncomplete);
    envTable.back() = 0x5000;
    --maps[3].end;
    assert(run().coverage == FindingCoverage::kIncomplete);
    assert(observe_jni_tables(nullptr, nullptr, {}).coverage == FindingCoverage::kIncomplete);
}
