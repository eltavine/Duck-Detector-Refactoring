#include "memory/detectors/legacy_linker_abi.h"
#include <cassert>
#include <string_view>
using namespace duckdetector::memory;

int main() {
    // Symbols observed in local Android 14 fuxi, Android 15 MI 5s, Android 17 x86_64.
    assert(classify_private_linker_symbol("__dl__ZL18g_soinfo_allocator") == LinkerPrivateSymbol::kAllocator);
    assert(classify_private_linker_symbol("__dl__ZL6solist") == LinkerPrivateSymbol::kOldList);
    assert(classify_private_linker_symbol("__dl__ZL6solist.llvm.15077524417225628948") ==
           LinkerPrivateSymbol::kOldList);
    assert(classify_private_linker_symbol("__dl__ZL11solist_head.llvm.8473669387983247723") ==
           LinkerPrivateSymbol::kListHead);
    assert(classify_private_linker_symbol("__dl__ZL18g_soinfo_allocator.llvm.6006910675104612205") ==
           LinkerPrivateSymbol::kAllocator);
    assert(classify_private_linker_symbol("__dl__ZL8solinker.llvm.8473669387983247723") ==
           LinkerPrivateSymbol::kLinker);
    assert(classify_private_linker_symbol("__dl__ZL6somain") == LinkerPrivateSymbol::kMain);
    assert(classify_private_linker_symbol("__dl__ZL4vdso") == LinkerPrivateSymbol::kVdso);
    assert(classify_private_linker_symbol("__dl__ZL6solist.llvm.") == LinkerPrivateSymbol::kUnknown);
    assert(classify_private_linker_symbol("__dl__ZL6solist.llvm.bad") == LinkerPrivateSymbol::kUnknown);
    assert(classify_private_linker_symbol("__dl__ZL6solist.llvm.3extra") == LinkerPrivateSymbol::kUnknown);
    assert(classify_private_linker_symbol("__dl__ZL6solist_compromised") == LinkerPrivateSymbol::kUnknown);
    assert(classify_private_linker_symbol("__dl__ZL6solist_head") == LinkerPrivateSymbol::kUnknown);
}
