#include <jni.h>
#include "common/jni_utf8.h"
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <string_view>
#include <time.h>
#include <unistd.h>
#include <climits>
#include <optional>
#include <utility>
#include <cstdint>
#include <cstdlib>
#include <sstream>
#include <string>
#include <vector>
#include "common/mount_id_observation.h"
#include "preload/mnt_strings_probe.h"

// Probe only permission/first-entry semantics, never enumerate an entire directory
// while holding up the app zygote's preload lifecycle.
extern "C" JNIEXPORT jint JNICALL
Java_com_eltavine_duckdetector_capability_selinuxpolicy_data_AppZygoteMountPermissionProbe_nativeFirstDirectoryEntry(
        JNIEnv *env, jobject, jstring path) {
    if (path == nullptr) return -EINVAL;
    const char *name = env->GetStringUTFChars(path, nullptr);
    if (name == nullptr) return -ENOMEM;
    char label[1024]{};
    const auto size = lgetxattr(name, "security.selinux", label, sizeof(label) - 1);
    if (size < 0) {
        const int error = errno;
        env->ReleaseStringUTFChars(path, name);
        return -error;
    }
    std::string_view context(label, static_cast<size_t>(size));
    if (!context.empty() && context.back() == '\0') context.remove_suffix(1);
    struct stat st{};
    if (context != "u:object_r:tmpfs:s0" || stat(name, &st) != 0 || !S_ISDIR(st.st_mode)) {
        env->ReleaseStringUTFChars(path, name);
        return 0;
    }
    errno = 0;
    DIR *dir = opendir(name);
    const int openError = errno;
    env->ReleaseStringUTFChars(path, name);
    if (dir == nullptr) return -4096 - openError;
    errno = 0;
    const dirent *entry = readdir(dir);
    const int readError = errno;
    closedir(dir);
    if (entry != nullptr) return 1;
    return readError == 0 ? 0 : -readError;
}

// The NativeTest app-zygote attr/current experiment uses CLOCK_REALTIME_COARSE
// *before* a 100 us sleep, followed by fstatat(AT_SYMLINK_NOFOLLOW).
// A Java wall-clock observation is retained separately as a fallback.
extern "C" JNIEXPORT jlongArray JNICALL
Java_com_eltavine_duckdetector_capability_selinuxpolicy_data_AppZygoteMountPermissionProbe_nativeAttrCtimeDelta(
        JNIEnv *env, jobject) {
    jlong values[3]{0, 0, 0};
    timespec started{};
    if (clock_gettime(CLOCK_REALTIME_COARSE, &started) != 0) {
        values[2] = errno;
    } else {
        (void)usleep(100);
        struct stat st{};
        if (fstatat(AT_FDCWD, "/proc/self/attr/current", &st,
                    AT_SYMLINK_NOFOLLOW) != 0) {
            values[2] = errno;
        } else {
            values[0] = 1;
            values[1] = (static_cast<jlong>(st.st_ctim.tv_sec) -
                         static_cast<jlong>(started.tv_sec)) * 1000000000LL +
                        static_cast<jlong>(st.st_ctim.tv_nsec) - started.tv_nsec;
        }
    }
    jlongArray output = env->NewLongArray(3);
    if (output != nullptr) env->SetLongArrayRegion(output, 0, 3, values);
    return output;
}

namespace {
struct LegacyMountEntry {
    int id = 0;
    std::string target;
};

std::optional<std::vector<LegacyMountEntry>> read_legacy_mount_records(const std::string &raw) {
    std::vector<LegacyMountEntry> mounts;
    std::istringstream file(raw);
    std::string line;
    while (std::getline(file, line)) {
        if (line.empty()) continue;
        // A truncated or malformed record cannot justify asserting an ID
        // is absent. Fail the entire original-pattern observation instead.
        if (line.size() > 65536 || line.find(" - ") == std::string::npos)
            return std::nullopt;
        std::istringstream fields(line);
        std::string id, parent, device, root, point;
        if (!(fields >> id >> parent >> device >> root >> point))
            return std::nullopt;
        if (id.empty() || id.find_first_not_of("0123456789") != std::string::npos)
            return std::nullopt;
        errno = 0;
        char *end = nullptr;
        const unsigned long parsed = strtoul(id.c_str(), &end, 10);
        if (errno != 0 || end == id.c_str() || *end != '\0' ||
            parsed == 0 || parsed > INT_MAX || point.empty() || point[0] != '/')
            return std::nullopt;
        mounts.push_back({static_cast<int>(parsed), std::move(point)});
    }
    if (mounts.empty()) return std::nullopt;
    return mounts;
}
}  // namespace

// Shared with early preload and runtime. Bit8 needs a separately captured
// historical mntent TLS target; it cannot be deduced from mountinfo alone.
extern "C" JNIEXPORT jobjectArray JNICALL
Java_com_eltavine_duckdetector_capability_selinuxpolicy_data_AppZygoteMountPermissionProbe_nativeOriginalMountIdMarkers(
        JNIEnv *env, jobject, jstring mountinfo, jstring historicalTarget) {
    if (mountinfo == nullptr || env->GetStringUTFLength(mountinfo) > 8 * 1024 * 1024)
        return nullptr;
    const char *chars = env->GetStringUTFChars(mountinfo, nullptr);
    if (chars == nullptr) return nullptr;
    const auto records = read_legacy_mount_records(chars);
    env->ReleaseStringUTFChars(mountinfo, chars);
    if (!records) return nullptr;
    // Existing bounded Bionic TLS sampler: the getmntent probe runs only in
    // a disposable clone, so the parent app_zygote TLS buffer is not changed.
    // The historical target is the ONLY admissible input for original bit8.
    std::string target;
    std::string historicalDetail;
    if (historicalTarget == nullptr) {
        const auto historical = duckdetector::preload::mnt_strings::sample_parent_tls();
        if (historical.observed) {
            target = historical.record.target;
            historicalDetail = "NativeTest bit8 historical TLS target=" + target +
                "; source=" + historical.record.source;
        } else {
            historicalDetail = "NativeTest bit8 historical TLS unavailable: " +
                historical.status + " (errno=" + std::to_string(historical.error) + ")";
        }
    } else {
        const char *targetChars = env->GetStringUTFChars(historicalTarget, nullptr);
        if (targetChars == nullptr) return nullptr;
        target = targetChars;
        env->ReleaseStringUTFChars(historicalTarget, targetChars);
        historicalDetail = target.empty() ? "NativeTest bit8 historical TLS unavailable: no startup record"
                                         : "NativeTest bit8 historical TLS target=" + target;
    }
    const auto legacy = duckdetector::common::observe_nativetest_mount_id_paths(*records, target);
    std::vector<std::string> descriptions = legacy.explanations;
    descriptions.push_back("NativeTest mount bits=" + std::to_string(legacy.legacyBits));
    descriptions.push_back(historicalDetail);
    jclass stringClass = env->FindClass("java/lang/String");
    if (stringClass == nullptr) return nullptr;
    auto output = env->NewObjectArray(static_cast<jsize>(descriptions.size()),
                                      stringClass, nullptr);
    if (output == nullptr) return nullptr;
    for (std::size_t index = 0; index < descriptions.size(); ++index) {
        jstring value = duckdetector::common::new_display_string(env, descriptions[index]);
        if (value == nullptr) return nullptr;
        env->SetObjectArrayElement(output, static_cast<jsize>(index), value);
        env->DeleteLocalRef(value);
        if (env->ExceptionCheck()) return nullptr;
    }
    return output;
}
