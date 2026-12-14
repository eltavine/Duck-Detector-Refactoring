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

namespace duckdetector::bindertiming {
// Never launch another synchronous call after a detected expiry. The
// in-flight call itself is not cancellable. An incomplete batch is discarded.
template <typename Allowed, typename Transaction>
bool run_timing_batch(int calls, Allowed&& allowed, Transaction&& transact) {
    for (int i = 0; i < calls; ++i) {
        if (!allowed() || !transact()) return false;
    }
    return allowed();
}
}  // namespace duckdetector::bindertiming
