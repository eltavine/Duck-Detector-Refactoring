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
#pragma once
#include <string_view>

namespace duckdetector::memory {

// Known private Android linker symbol shapes; these are not a stable ABI.
// Never accept arbitrary symbol-prefix matches or a non-numeric LTO suffix.
enum class LinkerPrivateSymbol {
    kUnknown,
    kAllocator,
    kOldList,
    kListHead,
    kMain,
    kLinker,
    kVdso,
};

inline bool exact_or_llvm_number(std::string_view name, std::string_view base) {
    if (name == base) return true;
    if (!name.starts_with(base) || !name.substr(base.size()).starts_with(".llvm.")) return false;
    const auto suffix = name.substr(base.size() + 6);
    if (suffix.empty()) return false;
    for (char c : suffix) if (c < '0' || c > '9') return false;
    return true;
}

inline LinkerPrivateSymbol classify_private_linker_symbol(std::string_view name) {
    if (exact_or_llvm_number(name, "__dl__ZL18g_soinfo_allocator")) return LinkerPrivateSymbol::kAllocator;
    if (exact_or_llvm_number(name, "__dl__ZL11solist_head")) return LinkerPrivateSymbol::kListHead;
    if (exact_or_llvm_number(name, "__dl__ZL6solist")) return LinkerPrivateSymbol::kOldList;
    if (exact_or_llvm_number(name, "__dl__ZL6somain")) return LinkerPrivateSymbol::kMain;
    if (exact_or_llvm_number(name, "__dl__ZL8solinker")) return LinkerPrivateSymbol::kLinker;
    if (exact_or_llvm_number(name, "__dl__ZL4vdso")) return LinkerPrivateSymbol::kVdso;
    return LinkerPrivateSymbol::kUnknown;
}
} // namespace duckdetector::memory
