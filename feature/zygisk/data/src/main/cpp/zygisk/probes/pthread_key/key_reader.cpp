// SPDX-License-Identifier: Apache-2.0
#include "zygisk/probes/pthread_key/key_table.h"
#include "zygisk/common/self_memory.h"
#include "zygisk/probes/pthread_key/key_objects.h"

#include <android/api-level.h>
#include <cerrno>
#include <dlfcn.h>
#include <fcntl.h>
#include <limits>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace duckdetector::zygisk::pthread_key {
    namespace {
        constexpr size_t kMaxImage = 32 * 1024 * 1024;

        struct File {
            int fd;
            explicit File(const char *path) : fd(open(path, O_RDONLY | O_CLOEXEC)) {}
            ~File() { if (fd >= 0) close(fd); }
            File(const File &) = delete;
            File &operator=(const File &) = delete;
        };

        bool read_at(const int fd, const uintptr_t offset, void *out, const size_t bytes) {
            if (offset > uint64_t(std::numeric_limits<off64_t>::max()) ||
                bytes > uint64_t(std::numeric_limits<off64_t>::max()) - offset) {
                return false;
            }
            size_t done = 0;
            int interruptions = 0;
            while (done < bytes) {
                const auto count = pread64(
                        fd, static_cast<char *>(out) + done, bytes - done, offset + done);
                if (count < 0 && errno == EINTR && ++interruptions <= 4) continue;
                if (count == 0) errno = EIO;
                if (count <= 0) return false;
                done += static_cast<size_t>(count);
            }
            return true;
        }

        bool covered_rw(const std::vector<MapEntry> &maps, uintptr_t start, const size_t bytes) {
            if (bytes == 0 || bytes > std::numeric_limits<uintptr_t>::max() - start) return false;
            const uintptr_t end = start + bytes;
            for (const auto &map : maps) {
                if (map.end <= start) continue;
                if (map.start > start || !map.readable() || !map.writable()) return false;
                if (map.end >= end) return true;
                start = map.end;
            }
            return false;
        }

        KeyTableSnapshot failure(const TableState state, const std::string &detail) {
            KeyTableSnapshot out;
            out.state = state;
            out.detail = detail;
            return out;
        }

        KeyTableSnapshot io_failure(const char *operation, const int error) {
            return failure(
                    error == EACCES || error == EPERM
                        ? TableState::kPermissionDenied
                        : TableState::kUnavailable,
                    std::string(operation) + " failed (errno " + std::to_string(error) + ").");
        }
    }  // namespace

    KeyTableSnapshot read_key_table(const std::vector<MapEntry> &maps) {
        // AOSP Bionic pthread_key_internal_t key_map[130] is reviewed for Android 10-17.
        const int api = android_get_device_api_level();
        if (api < 29 || api > 37) {
            return failure(TableState::kUnsupported,
                           "Thread-key table layout is reviewed for Android 10-17.");
        }
        void *entry = dlsym(RTLD_DEFAULT, "pthread_key_create");
        Dl_info info{};
        if (entry == nullptr || dladdr(entry, &info) == 0 ||
            info.dli_fname == nullptr || info.dli_fbase == nullptr) {
            return failure(TableState::kUnavailable, "Cannot identify the loaded libc image.");
        }
        const std::string path(info.dli_fname);
        if (path.substr(path.find_last_of('/') + 1) != "libc.so") {
            return failure(TableState::kUnavailable,
                           "pthread_key_create does not resolve inside libc.so.");
        }
        File image_file(path.c_str());
        if (image_file.fd < 0) return io_failure("Opening libc", errno);
        struct stat st{};
        if (fstat(image_file.fd, &st) != 0) return io_failure("Inspecting libc", errno);

        // Require exact device + 64-bit inode identity between mapped code and opened ELF image.
        const auto *loaded = find_map_for_address(maps, reinterpret_cast<uintptr_t>(entry));
        if (loaded == nullptr || loaded->inode == 0 || loaded->inode != st.st_ino ||
            loaded->device_major != major(st.st_dev) || loaded->device_minor != minor(st.st_dev)) {
            return failure(TableState::kUnavailable,
                           "The loaded libc mapping and symbol file have different identities.");
        }
        if (st.st_size <= 0 || uint64_t(st.st_size) > kMaxImage) {
            return failure(TableState::kUnsupported,
                           "Libc image exceeds the bounded symbol-reader size.");
        }

        std::vector<uint8_t> image(static_cast<size_t>(st.st_size));
        if (!read_at(image_file.fd, 0, image.data(), image.size())) {
            return io_failure("Reading libc symbols", errno);
        }

        const auto object = locate_key_map(image, reinterpret_cast<uintptr_t>(info.dli_fbase));
        if (object.state != ObjectState::kFound) {
            return failure(
                    object.state == ObjectState::kMalformed
                        ? TableState::kInvalid
                        : TableState::kUnsupported,
                    "Libc local pthread_key table symbol is missing or incompatible.");
        }
        if (object.size != sizeof(KeyArray) || !covered_rw(maps, object.address, sizeof(KeyArray))) {
            return failure(TableState::kUnavailable,
                           "Libc pthread_key table is outside readable writable mappings.");
        }

        SelfMemory memory;
        if (!memory.available()) {
            return io_failure("Creating a private memory-copy pipe", memory.error());
        }

        KeyTableSnapshot out;
        // Bionic key_map is lock-free; copy twice and require per-slot equality during analysis.
        if (!memory.read(object.address, out.first_slots.data(), sizeof(KeyArray)) ||
            !memory.read(object.address, out.second_slots.data(), sizeof(KeyArray))) {
            return io_failure("Reading pthread_key table", memory.error());
        }
        const long raw_page_size = sysconf(_SC_PAGESIZE);
        if (raw_page_size <= 0) {
            return failure(TableState::kUnavailable, "Process page size could not be determined.");
        }
        out.state = TableState::kCollected;
        out.page_size = static_cast<size_t>(raw_page_size);
        out.detail = "Read Bionic pthread_key table (" + std::to_string(kBionicPthreadKeyCount) +
                     " slots) from this process.";
        return out;
    }

}  // namespace duckdetector::zygisk::pthread_key
