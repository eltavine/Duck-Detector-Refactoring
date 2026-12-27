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

package com.eltavine.duckdetector.core.copy

/**
 * The semantic identity of a translated message.
 *
 * Each feature defines its own enum of keys in its pure-JVM presentation module. The feature's ui
 * module binds every entry to one of its own Android resources. Keys are never English source
 * text, resource names or raw evidence values, so moving or rewording a translation cannot change
 * which message is meant.
 */
public interface CopyKey
