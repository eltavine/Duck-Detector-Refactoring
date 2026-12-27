// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <jni.h>
#include "memory/common/types.h"

namespace duckdetector::memory {
Finding observe_jni_tables(JNIEnv *env, JavaVM *vm, const std::vector<MapEntry> &maps);
}
