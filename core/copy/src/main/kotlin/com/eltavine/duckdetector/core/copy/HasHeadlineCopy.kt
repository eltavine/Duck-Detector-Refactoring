/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.core.copy

/**
 * Optional capability of a canonical headline model that also offers typed, localized copy.
 *
 * The report contract stays independent of localization. Consumers that can render typed copy
 * discover this capability with a safe cast, while every other consumer keeps using the canonical
 * fields and the literal fallback. Null means no typed copy was supplied for this observation.
 */
public interface HasHeadlineCopy {
    public val typedCopy: DetectorHeadlineCopy?
}
