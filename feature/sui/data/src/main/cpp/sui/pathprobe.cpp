// SPDX-License-Identifier: Apache-2.0
#include <jni.h>
#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <link.h>
#include <string>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/inotify.h>
#include <sys/syscall.h>
#include <unistd.h>

// Read-only, no symlink traversal for open, no write/mount/setuid/privileged call.
// Format: statErr|lstatErr|openErr|mode|uid|size|first4Hex (errno 0 = success).
extern "C" JNIEXPORT jstring JNICALL
Java_com_eltavine_duckdetector_features_sui_data_repository_NativePathProbe_probe(
    JNIEnv* env, jobject /*self*/, jstring java_path) {
    if (!java_path) return env->NewStringUTF("22|22|22|0|0|0|-");
    const char* path = env->GetStringUTFChars(java_path, nullptr);
    if (!path) return nullptr;
    struct stat st{};
    int stat_err = stat(path, &st) == 0 ? 0 : errno;
    struct stat lst{};
    int lstat_err = lstat(path, &lst) == 0 ? 0 : errno;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    int open_err = fd < 0 ? errno : 0;
    char prefix[16] = "-";
    if (fd >= 0) {
        unsigned char buf[4]{};
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n > 0) {
            prefix[0] = '\0';
            for (ssize_t i = 0; i < n; ++i) {
                char byte[3];
                snprintf(byte, sizeof(byte), "%02x", buf[i]);
                strncat(prefix, byte, sizeof(prefix) - strlen(prefix) - 1);
            }
        }
        close(fd);
    }
    char result[192];
    snprintf(result, sizeof(result), "%d|%d|%d|%o|%u|%" PRId64 "|%s",
             stat_err, lstat_err, open_err, stat_err == 0 ? st.st_mode : 0,
             stat_err == 0 ? st.st_uid : 0, stat_err == 0 ? (int64_t)st.st_size : 0, prefix);
    env->ReleaseStringUTFChars(java_path, path);
    return env->NewStringUTF(result);
}
