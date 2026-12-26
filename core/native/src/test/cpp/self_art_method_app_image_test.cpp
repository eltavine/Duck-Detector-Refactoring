// SPDX-License-Identifier: Apache-2.0
// Uninvoked native methods of a class loaded from an app image hold the primary boot image's
// JNI dlsym lookup trampoline, at the start of boot.oat's code, instead of libart's stub.
#include "common/self_art_method_integrity.h"

#include <cassert>
#include <cstddef>
#include <cstdint>

using namespace duckdetector::common;

namespace {

    struct FakeArtMethod {
        std::uint32_t declaring_class = 0x11223344U;
        std::uint32_t access_flags = kAccPublic | kAccStatic | kAccNative;
        std::uint32_t dex_method_index = 7U;
        std::uint16_t method_index = 3U;
        std::uint16_t hotness_count = 0U;
        std::uintptr_t data = 0U;
        std::uintptr_t entry_point = 0U;
    };

    constexpr char kBootOat[] = "/system/framework/arm64/boot.oat";
    constexpr std::uintptr_t kSelfSoFn = 0x71001000ULL;
    constexpr std::uintptr_t kQuickEntry = 0x70001000ULL;
    constexpr std::uintptr_t kLibArtStub = 0x79001000ULL;
    constexpr std::uintptr_t kBootOatTrampoline = 0x7a000000ULL + kBootOatCodeAlignment;
    constexpr std::uintptr_t kRwxBootOat = 0x7b000000ULL + kBootOatCodeAlignment;
    constexpr std::uintptr_t kBootOatOtherCode = 0x7a2238b0ULL;
    constexpr std::uintptr_t kAppOdexCode = 0x7c000000ULL + kBootOatCodeAlignment;
    constexpr std::uintptr_t kBootOatNextTrampoline = 0x7a000000ULL + 2U * kBootOatCodeAlignment;

    CodeAddressInfo classify(std::uintptr_t address) {
        switch (address) {
            case kQuickEntry:
            case kLibArtStub:
                return classify_mapping_and_symbol(
                        "/apex/com.android.art/lib64/libart.so", "", true, false, false);
            case kBootOatTrampoline:
            case kBootOatNextTrampoline:
            case kBootOatOtherCode:
                return classify_mapping_and_symbol(
                        kBootOat, "", true, false, false, address - 0x7a000000ULL);
            case kRwxBootOat:
                return classify_mapping_and_symbol(kBootOat, "", true, false, true, kBootOatCodeAlignment);
            case kAppOdexCode:
                return classify_mapping_and_symbol(
                        "/data/app/com.eltavine.duckdetector/oat/arm64/base.odex",
                        "", true, false, false, kBootOatCodeAlignment);
            default:
                return classify_mapping_and_symbol("", "", false, false);
        }
    }

    void test_mapping_classification() {
        const auto trampoline = [](const char *path, bool writable, std::uintptr_t offset) {
            return classify_mapping_and_symbol(path, "", true, false, writable, offset)
                    .is_boot_oat_jni_lookup_trampoline;
        };
        // Only the two offsets where the oat writer puts the trampoline qualify.
        assert(trampoline(kBootOat, false, kBootOatCodeAlignment));
        assert(trampoline(kBootOat, false, 0U));
        assert(trampoline("/data/dalvik-cache/arm64/system@framework@boot.oat", false, kBootOatCodeAlignment));
        assert(!trampoline(kBootOat, false, kBootOatCodeAlignment / 2U));
        assert(!trampoline(kBootOat, false, kBootOatCodeAlignment + 4U));
        // The next trampoline (critical native lookup) and later code do not.
        assert(!trampoline(kBootOat, false, 2U * kBootOatCodeAlignment));
        assert(!trampoline(kBootOat, false, 4095U));
        assert(!trampoline(kBootOat, false, 4096U));
        assert(!trampoline(kBootOat, true, kBootOatCodeAlignment));
        assert(!trampoline("/system/framework/arm64/boot-framework.oat", false, kBootOatCodeAlignment));
        assert(!trampoline("/data/local/tmp/notboot.oat", false, kBootOatCodeAlignment));
        assert(!trampoline("/data/app/com.eltavine.duckdetector/oat/arm64/base.odex", false, kBootOatCodeAlignment));
        // Without a known offset nothing in boot.oat qualifies.
        assert(!classify_mapping_and_symbol(kBootOat, "", true, false).is_boot_oat_jni_lookup_trampoline);
    }

    void test_uninvoked_native_targets() {
        ArtMethodLayout layout;
        layout.status = LayoutStatus::kSupported;
        layout.stride = sizeof(FakeArtMethod);
        layout.access_flags_offset = offsetof(FakeArtMethod, access_flags);
        layout.data_offset = offsetof(FakeArtMethod, data);
        layout.entry_point_offset = offsetof(FakeArtMethod, entry_point);
        assert(layout.is_supported());

        FakeArtMethod native{};
        native.entry_point = kQuickEntry;
        const auto observe = [&](std::uintptr_t target, bool allow_stub) {
            native.data = target;
            return verify_native_jni_method(
                    layout, reinterpret_cast<const std::uint8_t *>(&native),
                    kSelfSoFn, classify, allow_stub).observations;
        };
        assert(observe(kSelfSoFn, false) == kIntegrityFlagNone);
        assert(observe(kLibArtStub, true) == kIntegrityFlagNone);
        // The boot.oat trampoline is accepted exactly where the libart stub is.
        assert(observe(kBootOatTrampoline, true) == kIntegrityFlagNone);
        assert((observe(kBootOatTrampoline, false) & kIntegrityFlagNativeJniRedirect) != 0U);
        // Nothing else in or around it is: a writable mapping, the next boot.oat trampoline, other
        // boot.oat code, the app's odex.
        assert((observe(kRwxBootOat, true) & kIntegrityFlagNativeJniRedirect) != 0U);
        assert((observe(kBootOatNextTrampoline, true) & kIntegrityFlagNativeJniRedirect) != 0U);
        assert((observe(kBootOatOtherCode, true) & kIntegrityFlagNativeJniRedirect) != 0U);
        assert((observe(kAppOdexCode, true) & kIntegrityFlagNativeJniRedirect) != 0U);
    }

}  // namespace

int main() {
    test_mapping_classification();
    test_uninvoked_native_targets();
    return 0;
}
