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
#include <algorithm>
#include <cstdint>
#include <map>
#include <string>

namespace duckdetector::memory {
struct RuntimeWatch { int wd; uint64_t dev; uint64_t ino; };
using RuntimeWatchMap = std::map<std::string, RuntimeWatch>;

inline bool same_watch_inode(const RuntimeWatch& watch, uint64_t dev, uint64_t ino) {
    return watch.dev == dev && watch.ino == ino;
}

inline bool watch_referenced(const RuntimeWatchMap& known, int self_watch, int wd) {
    return wd == self_watch || std::any_of(known.begin(), known.end(),
        [wd](const auto& pair) { return pair.second.wd == wd; });
}

template <typename Remove>
RuntimeWatchMap::iterator erase_thread_watch(RuntimeWatchMap& known, int self_watch,
        RuntimeWatchMap::iterator it, Remove remove) {
    const int wd = it->second.wd;
    const auto next = known.erase(it);
    if (!watch_referenced(known, self_watch, wd)) remove(wd);
    return next;
}

inline void forget_ignored_watch(RuntimeWatchMap& known, int wd) {
    for (auto it = known.begin(); it != known.end();) {
        if (it->second.wd == wd) it = known.erase(it);
        else ++it;
    }
}
}
