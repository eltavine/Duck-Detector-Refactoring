#include "systemproperties/prop_area_parser.h"
#include "systemproperties/prop_area_file.h"
#include <algorithm>
#include <fstream>
#include <filesystem>
#include <string>
#include <cassert>
#include <cstring>
#include <vector>
using namespace systemproperties;

static void put(std::vector<uint8_t>& bytes, size_t offset, const void* data, size_t size) {
    std::memcpy(bytes.data() + offset, data, size);
}

static bool parse(const std::vector<uint8_t>& bytes, bool dirty, size_t expected = 0) {
    std::vector<HoleRun> holes;
    PropAreaParser parser(bytes.data(), bytes.size(), dirty);
    const bool ok = parser.parse(&holes);
    if (ok) assert(holes.size() == expected);
    return ok;
}

static void fixture(bool dirty) {
    const uint32_t nodeOffset = sizeof(DiskPropTrieNode) + (dirty ? kDirtyBackupAreaSize : 0);
    const uint32_t propOffset = nodeOffset + align_up(sizeof(DiskPropTrieNode) + 2);
    const uint32_t valueOffset = propOffset + align_up(sizeof(DiskPropInfo) + sizeof("ro.x"));
    std::vector<uint8_t> bytes(valueOffset + 100);
    DiskPropTrieNode root{};
    root.children = nodeOffset;
    DiskPropTrieNode node{};
    node.namelen = 1;
    node.prop = propOffset;
    DiskPropInfo prop{};
    prop.serial = kLongFlag;
    prop.long_property.offset = valueOffset - propOffset;
    put(bytes, 0, &root, sizeof(root));
    put(bytes, nodeOffset, &node, sizeof(node));
    put(bytes, nodeOffset + sizeof(node), "x", 2);
    put(bytes, propOffset, &prop, sizeof(prop));
    put(bytes, propOffset + sizeof(prop), "ro.x", sizeof("ro.x"));
    std::memset(bytes.data() + valueOffset, 'x', 99);
    assert(parse(bytes, dirty));
    if (dirty) assert(parse(bytes, false, 1));
    else assert(!parse(bytes, true));
    // A Bionic trie has one parent per allocation; repeated references are invalid.
    root.right = nodeOffset;
    put(bytes, 0, &root, sizeof(root));
    assert(!parse(bytes, dirty));
    {
        PropAreaParser parser(bytes.data(), bytes.size(), dirty);
        std::vector<HoleRun> holes;
        assert(!parser.parse(&holes) && parser.allocation_overlap());
        unsigned visits = 0;
        assert(parser.visit_properties([&](const PropAreaParser &, uint32_t,
                                           const DiskPropInfo &, std::string_view name) {
            assert(name == "ro.x");
            ++visits;
        }));
        assert(visits == 1);

    }
    root.right = 0;
    put(bytes, 0, &root, sizeof(root));
    node.children = nodeOffset;
    put(bytes, nodeOffset, &node, sizeof(node));
    assert(!parse(bytes, dirty));
    node.children = 0;
    put(bytes, nodeOffset, &node, sizeof(node));
    // A second allocation points inside the first one.
    prop.long_property.offset = sizeof(DiskPropInfo);
    put(bytes, propOffset, &prop, sizeof(prop));
    assert(!parse(bytes, dirty));
    prop.long_property.offset = UINT32_MAX - propOffset + 1U;
    put(bytes, propOffset, &prop, sizeof(prop));
    assert(!parse(bytes, dirty));
    {
        PropAreaParser parser(bytes.data(), bytes.size(), dirty);
        unsigned visits = 0;
        assert(parser.visit_properties([&](const PropAreaParser &, uint32_t,
                                           const DiskPropInfo &, std::string_view name) {
            assert(name == "ro.x"); ++visits;
        }));
        assert(visits == 1);
    }
    root.children = nodeOffset + 1;
    put(bytes, 0, &root, sizeof(root));
    assert(!parse(bytes, dirty));
}

// Mutable properties use bit 16 as part of the update counter, not a long-value flag.
static void mutable_serial_fixture(bool dirty) {
    const uint32_t nodeOffset = sizeof(DiskPropTrieNode) + (dirty ? kDirtyBackupAreaSize : 0);
    const uint32_t propOffset = nodeOffset + align_up(sizeof(DiskPropTrieNode) + 2);
    std::vector<uint8_t> bytes(propOffset + align_up(sizeof(DiskPropInfo) + 2));
    DiskPropTrieNode root{};
    root.children = nodeOffset;
    DiskPropTrieNode node{};
    node.namelen = 1;
    node.prop = propOffset;
    DiskPropInfo prop{};
    prop.serial = (1U << 24) | kLongFlag;
    prop.value[0] = 'v';
    put(bytes, 0, &root, sizeof(root));
    put(bytes, nodeOffset, &node, sizeof(node));
    put(bytes, nodeOffset + sizeof(node), "x", 2);
    put(bytes, propOffset, &prop, sizeof(prop));
    put(bytes, propOffset + sizeof(prop), "x", 2);
    assert(parse(bytes, dirty));
}

static void catalog_fixture(const char *path) {
    std::vector<std::string> names = {"u:object_r:vendor-prop:s0:c1,c2", "vendor.prop", std::string(300, 'x'),
                                      std::string(5000, 'x'), "../escape", ".", "..", "property_info", "properties_serial"};
    for (int i = 0; i < 4097; ++i) names.push_back("vendor_prop_" + std::to_string(i));
    const uint32_t count = static_cast<uint32_t>(names.size());
    const uint32_t offset = 24;
    std::vector<uint8_t> bytes(4 * 1024 * 1024 + 1);
    uint32_t cursor = offset + sizeof(uint32_t) * (count + 1);
    put(bytes, offset, &count, sizeof(count));
    for (uint32_t i = 0; i < count; ++i) {
        put(bytes, offset + sizeof(uint32_t) * (i + 1), &cursor, sizeof(cursor));
        put(bytes, cursor, names[i].c_str(), names[i].size() + 1);
        cursor += static_cast<uint32_t>(names[i].size() + 1);
    }
    uint32_t header[] = {2, 1, static_cast<uint32_t>(bytes.size()), offset, 0, 0};
    auto write_fixture = [&] {
        put(bytes, 0, header, sizeof(header));
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char *>(bytes.data()), bytes.size());
        assert(out.good());
    };
    write_fixture();
    const auto contexts = read_catalog_prop_area_contexts(path);
    assert(contexts.size() == 4100);
    for (size_t i = 0; i < 3; ++i) {
        assert(std::find(contexts.begin(), contexts.end(), names[i]) != contexts.end());
    }
    assert(std::find(contexts.begin(), contexts.end(), "vendor_prop_4096") != contexts.end());
    header[1] = 2;
    write_fixture();
    assert(read_catalog_prop_area_contexts(path).empty());
    header[1] = 1;
    header[2]--;
    write_fixture();
    assert(read_catalog_prop_area_contexts(path).empty());
    header[2]++;
    const uint32_t invalid_count = UINT32_MAX;
    put(bytes, offset, &invalid_count, sizeof(invalid_count));
    write_fixture();
    assert(read_catalog_prop_area_contexts(path).empty());
    put(bytes, offset, &count, sizeof(count));
    const uint32_t invalid_pos = static_cast<uint32_t>(bytes.size());
    put(bytes, offset + sizeof(count), &invalid_pos, sizeof(invalid_pos));
    write_fixture();
    assert(read_catalog_prop_area_contexts(path).empty());
    const uint32_t unterminated = static_cast<uint32_t>(bytes.size() - 1);
    bytes.back() = 'x';
    put(bytes, offset + sizeof(count), &unterminated, sizeof(unterminated));
    write_fixture();
    assert(read_catalog_prop_area_contexts(path).empty());
}

static void deep_area_fixture(const char *path) {
    constexpr uint32_t stride = sizeof(DiskPropTrieNode) + 4;
    constexpr uint32_t count = 600;
    constexpr uint32_t start = sizeof(DiskPropTrieNode) + kDirtyBackupAreaSize;
    std::vector<uint8_t> data(start + count * stride);
    DiskPropTrieNode root{};
    root.children = start;
    put(data, 0, &root, sizeof(root));
    for (uint32_t i = 0; i < count; ++i) {
        DiskPropTrieNode node{};
        node.namelen = 1;
        node.children = i + 1 == count ? 0 : start + (i + 1) * stride;
        const uint32_t pos = start + i * stride;
        put(data, pos, &node, sizeof(node));
        put(data, pos + sizeof(node), "x", 2);
    }
    assert(parse(data, true));
    DiskPropAreaHeader header{};
    header.bytes_used = static_cast<uint32_t>(data.size());
    header.magic = kPropAreaMagic;
    header.version = kPropAreaVersion;
    std::vector<uint8_t> bytes(2 * 1024 * 1024);
    put(bytes, 0, &header, sizeof(header));
    put(bytes, sizeof(header), data.data(), data.size());
    auto write_area = [&] {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char *>(bytes.data()), bytes.size());
        assert(out.good());
    };
    write_area();
    bool overlap = true;
    const auto holes = scan_prop_area_file(path, true, {}, &overlap);
    assert(holes && holes->empty() && !overlap);
    root.right = start;
    put(bytes, sizeof(header), &root, sizeof(root));
    write_area();
    assert(!scan_prop_area_file(path, true, {}, &overlap) && overlap);
    root.right = 0;
    root.children = 3;
    put(bytes, sizeof(header), &root, sizeof(root));
    write_area();
    assert(!scan_prop_area_file(path, true, {}, &overlap) && !overlap);
}

static void shared_metadata_fixture(const char *path) {
    PropAreaMetadata metadata{};
    metadata.link = {.available = true, .regular = true, .mode = 0644, .uid = 0, .gid = 0};
    metadata.target = metadata.link;
    metadata.link_stable = true;
    auto system = describe_prop_area_metadata(metadata, "vendor.prop", PropAreaMetadataView::kStableRegularLink);
    auto custom = describe_prop_area_metadata(metadata, "vendor.prop", PropAreaMetadataView::kResolvedPath);
    assert(system && system->find("mode differs from 0444") != std::string::npos);
    assert(custom && custom->find("mode=644 uid=0 gid=0") != std::string::npos);
    metadata.link_stable = false;
    assert(!describe_prop_area_metadata(metadata, "vendor.prop", PropAreaMetadataView::kStableRegularLink));
    assert(describe_prop_area_metadata(metadata, "vendor.prop", PropAreaMetadataView::kResolvedPath));
    metadata.link_stable = true;
    metadata.link.regular = false;
    assert(!describe_prop_area_metadata(metadata, "vendor.prop", PropAreaMetadataView::kStableRegularLink));
    assert(describe_prop_area_metadata(metadata, "vendor.prop", PropAreaMetadataView::kResolvedPath));
    metadata.link.regular = true;
    metadata.link.mode = 0444;
    metadata.target.mode = 0444;
    metadata.label = "noncanonical-label";
    assert(describe_prop_area_metadata(metadata, "vendor.prop", PropAreaMetadataView::kStableRegularLink)->find("SELinux label") != std::string::npos);
    assert(describe_prop_area_metadata(metadata, "vendor.prop", PropAreaMetadataView::kResolvedPath)->find("expected=vendor.prop") != std::string::npos);

    // Preserve the original modules' distinct treatment of xattr lengths and NULs.
    metadata.label = std::string("vendor.prop\0tail", sizeof("vendor.prop\0tail") - 1);
    assert(describe_prop_area_metadata(metadata, "vendor.prop", PropAreaMetadataView::kStableRegularLink));
    assert(!describe_prop_area_metadata(metadata, "vendor.prop", PropAreaMetadataView::kResolvedPath));
    metadata.label = "";
    assert(!describe_prop_area_metadata(metadata, "vendor.prop", PropAreaMetadataView::kStableRegularLink));
    assert(describe_prop_area_metadata(metadata, "vendor.prop", PropAreaMetadataView::kResolvedPath));

    std::vector<HoleRun> holes{{.offset = 16, .length = 8}, {.offset = 28, .length = 4},
                               {.offset = 36, .length = 12}, {.offset = 52, .length = 4}};
    const auto detail = describe_prop_area_holes("vendor.prop", holes);
    assert(detail == "Found hole in prop area: vendor.prop (4 hole(s)) ranges @0x10+8, @0x1c+4, @0x24+12, ...");

    // Metadata collection is valid even when layout scanning is disabled on old Android.
    const auto observation = inspect_prop_area(path, true, {}, false);
    assert(!observation.holes && !observation.allocation_overlap);
    assert(observation.metadata.link.available && observation.metadata.target.available);
}

static void resource_boundary_fixture(const char *path) {
    namespace fs = std::filesystem;
    const fs::path parent = fs::path(path).parent_path() / "area_discovery";
    fs::create_directories(parent / "appcompat_override");
    fs::create_directories(parent / "not_a_context");
    fs::create_directories(parent / "u:object_r:replaced_prop:s0");
    std::ofstream(parent / "u:object_r:normal_prop:s0").close();
    // The catalog is the authoritative context list; directory enumeration
    // supplements it and must not erase the replaced context.
    const std::string name = "u:object_r:replaced_prop:s0";
    constexpr uint32_t offset = 6 * sizeof(uint32_t);
    constexpr uint32_t pos = offset + 2 * sizeof(uint32_t);
    std::vector<uint8_t> catalog(pos + name.size() + 1);
    const uint32_t header[6] = {1, 1, static_cast<uint32_t>(catalog.size()), offset, 0, 0};
    const uint32_t count = 1;
    put(catalog, 0, header, sizeof(header));
    put(catalog, offset, &count, sizeof(count));
    put(catalog, offset + sizeof(count), &pos, sizeof(pos));
    put(catalog, pos, name.c_str(), name.size() + 1);
    {
        std::ofstream stream(parent / "property_info", std::ios::binary);
        stream.write(reinterpret_cast<const char*>(catalog.data()), catalog.size());
    }
    const auto contexts = discover_prop_area_contexts(parent.string());
    assert(contexts.size() == 2);
    assert(std::find(contexts.begin(), contexts.end(), name) != contexts.end());
    assert(std::find(contexts.begin(), contexts.end(), "u:object_r:normal_prop:s0") != contexts.end());
    assert(is_skipped_entry("appcompat_override"));

    DiskPropAreaHeader area{};
    area.magic = kPropAreaMagic;
    area.version = kPropAreaVersion;
    area.bytes_used = 16 * 1024 * 1024 + 4;
    {
        std::ofstream stream(path, std::ios::binary | std::ios::trunc);
        stream.write(reinterpret_cast<const char*>(&area), sizeof(area));
    }
    fs::resize_file(path, sizeof(area) + static_cast<uint64_t>(area.bytes_used));
    auto over = inspect_prop_area(path, true);
    assert(over.readable && !over.holes && !over.allocation_overlap);
    fs::resize_file(path, sizeof(area));
    auto truncated = inspect_prop_area(path, true);
    assert(truncated.readable && !truncated.holes && !truncated.allocation_overlap);
    fs::remove_all(parent);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    catalog_fixture(argv[1]);
    deep_area_fixture(argv[1]);
    shared_metadata_fixture(argv[1]);
    resource_boundary_fixture(argv[1]);
    fixture(false);
    fixture(true);
    mutable_serial_fixture(false);
    mutable_serial_fixture(true);
}
