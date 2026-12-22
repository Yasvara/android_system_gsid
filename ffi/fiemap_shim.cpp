/*
 * Copyright (C) 2026 The Yasvara OS Project
 * Copyright (C) 2019 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "fiemap_shim.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/properties.h>
#include <android/os/IVold.h>
#include <binder/IServiceManager.h>
#include <ext4_utils/ext4_utils.h>
#include <fs_mgr.h>
#include <libavb/libavb.h>
#include <libdm/dm.h>
#include <libfiemap/image_manager.h>
#include <liblp/partition_opener.h>
#include <openssl/sha.h>
#include <selinux/android.h>

struct GsidImageManager {
    std::unique_ptr<android::fiemap::ImageManager> inner;
};

struct GsidMappedDevice {
    std::unique_ptr<android::fiemap::MappedDevice> inner;
};

static void copy_string_to_buf(const std::string& src, char* dst, size_t dst_len) {
    if (!dst || dst_len == 0) {
        return;
    }
    size_t n = src.size() < (dst_len - 1) ? src.size() : (dst_len - 1);
    std::memcpy(dst, src.data(), n);
    dst[n] = '\0';
}

extern "C" {

GsidImageManager* gsid_image_manager_open(const char* metadata_dir, const char* data_dir) {
    if (!metadata_dir || !data_dir) {
        return nullptr;
    }
    auto mgr = android::fiemap::ImageManager::Open(metadata_dir, data_dir);
    if (!mgr) {
        return nullptr;
    }
    return new (std::nothrow) GsidImageManager{std::move(mgr)};
}

void gsid_image_manager_close(GsidImageManager* manager) {
    delete manager;
}

bool gsid_image_manager_create_image(GsidImageManager* manager, const char* name, uint64_t size,
                                     int flags, GsidProgressCallback cb, void* user_data,
                                     int32_t* out_error_code, char* err_buf, size_t err_buf_len) {
    if (!manager || !manager->inner || !name) {
        if (out_error_code) *out_error_code = 1;
        copy_string_to_buf("Invalid arguments", err_buf, err_buf_len);
        return false;
    }
    int fiemap_flags = android::fiemap::ImageManager::CREATE_IMAGE_DEFAULT;
    if (flags & GSID_CREATE_IMAGE_READONLY) {
        fiemap_flags |= android::fiemap::ImageManager::CREATE_IMAGE_READONLY;
    }
    if (flags & GSID_CREATE_IMAGE_ZERO_FILL) {
        fiemap_flags |= android::fiemap::ImageManager::CREATE_IMAGE_ZERO_FILL;
    }
    auto progress = [cb, user_data](uint64_t bytes, uint64_t total) -> bool {
        if (!cb) return true;
        return cb(bytes, total, user_data);
    };
    auto status = manager->inner->CreateBackingImage(name, size, fiemap_flags, std::move(progress));
    if (!status.is_ok()) {
        if (out_error_code) *out_error_code = static_cast<int32_t>(status.error_code());
        copy_string_to_buf(status.string(), err_buf, err_buf_len);
        return false;
    }
    if (out_error_code) *out_error_code = 0;
    return true;
}

bool gsid_image_manager_delete_image(GsidImageManager* manager, const char* name) {
    if (!manager || !manager->inner || !name) return false;
    return manager->inner->DeleteBackingImage(name);
}

bool gsid_image_manager_backing_image_exists(const GsidImageManager* manager, const char* name) {
    if (!manager || !manager->inner || !name) return false;
    return manager->inner->BackingImageExists(name);
}

bool gsid_image_manager_is_image_mapped(const GsidImageManager* manager, const char* name) {
    if (!manager || !manager->inner || !name) return false;
    return manager->inner->IsImageMapped(name);
}

bool gsid_image_manager_map_image_device(GsidImageManager* manager, const char* name,
                                         uint64_t timeout_ms, char* out_path, size_t out_path_len) {
    if (!manager || !manager->inner || !name) return false;
    std::string path;
    bool ok = manager->inner->MapImageDevice(
            name, std::chrono::milliseconds(timeout_ms), &path);
    if (ok) {
        copy_string_to_buf(path, out_path, out_path_len);
    }
    return ok;
}

bool gsid_image_manager_unmap_image(GsidImageManager* manager, const char* name) {
    if (!manager || !manager->inner || !name) return false;
    return manager->inner->UnmapImageDevice(name);
}

bool gsid_image_manager_unmap_image_if_exists(GsidImageManager* manager, const char* name) {
    if (!manager || !manager->inner || !name) return false;
    return manager->inner->UnmapImageIfExists(name);
}

bool gsid_image_manager_validate(const GsidImageManager* manager) {
    if (!manager || !manager->inner) return false;
    return manager->inner->Validate();
}

void gsid_image_manager_get_all_backing_images(const GsidImageManager* manager,
                                               GsidStringCallback cb, void* user_data) {
    if (!manager || !manager->inner || !cb) return;
    auto images = manager->inner->GetAllBackingImages();
    for (const auto& img : images) {
        cb(img.c_str(), user_data);
    }
}

bool gsid_image_manager_zero_fill_new_image(GsidImageManager* manager, const char* name,
                                            uint64_t bytes, int32_t* out_error_code,
                                            char* err_buf, size_t err_buf_len) {
    if (!manager || !manager->inner || !name) {
        if (out_error_code) *out_error_code = 1;
        copy_string_to_buf("Invalid arguments", err_buf, err_buf_len);
        return false;
    }
    auto status = manager->inner->ZeroFillNewImage(name, bytes);
    if (!status.is_ok()) {
        if (out_error_code) *out_error_code = static_cast<int32_t>(status.error_code());
        copy_string_to_buf(status.string(), err_buf, err_buf_len);
        return false;
    }
    if (out_error_code) *out_error_code = 0;
    return true;
}

bool gsid_image_manager_remove_all_images(GsidImageManager* manager) {
    if (!manager || !manager->inner) return false;
    return manager->inner->RemoveAllImages();
}

bool gsid_image_manager_disable_image(GsidImageManager* manager, const char* name) {
    if (!manager || !manager->inner || !name) return false;
    return manager->inner->DisableImage(name);
}

bool gsid_image_manager_remove_disabled_images(GsidImageManager* manager) {
    if (!manager || !manager->inner) return false;
    return manager->inner->RemoveDisabledImages();
}

bool gsid_image_manager_is_image_disabled(const GsidImageManager* manager, const char* name) {
    if (!manager || !manager->inner || !name) return false;
    return manager->inner->IsImageDisabled(name);
}

bool gsid_image_manager_get_mapped_image_device(const GsidImageManager* manager, const char* name,
                                                char* out_path, size_t out_path_len) {
    if (!manager || !manager->inner || !name) return false;
    std::string path;
    if (!manager->inner->GetMappedImageDevice(name, &path)) {
        return false;
    }
    copy_string_to_buf(path, out_path, out_path_len);
    return true;
}

GsidMappedDevice* gsid_mapped_device_open(GsidImageManager* manager, const char* name,
                                          uint64_t timeout_ms) {
    if (!manager || !manager->inner || !name) return nullptr;
    auto dev = android::fiemap::MappedDevice::Open(
            manager->inner.get(), std::chrono::milliseconds(timeout_ms), name);
    if (!dev) return nullptr;
    return new (std::nothrow) GsidMappedDevice{std::move(dev)};
}

void gsid_mapped_device_close(GsidMappedDevice* device) {
    delete device;
}

int gsid_mapped_device_fd(const GsidMappedDevice* device) {
    if (!device || !device->inner) return -1;
    return device->inner->fd();
}

bool gsid_get_block_device_size(int fd, uint64_t* out_size) {
    if (fd < 0 || !out_size) return false;
    *out_size = get_block_device_size(fd);
    return *out_size > 0;
}

bool gsid_get_super_partition_size(uint64_t* out_size) {
    if (!out_size) return false;
    std::string super_name = fs_mgr_get_super_partition_name();
    android::fs_mgr::PartitionOpener opener;
    android::fs_mgr::BlockDeviceInfo info;
    if (!opener.GetInfo(super_name, &info)) {
        return false;
    }
    *out_size = info.size;
    return true;
}

bool gsid_get_bool_property(const char* key, bool default_value) {
    if (!key) return default_value;
    return android::base::GetBoolProperty(key, default_value);
}

bool gsid_set_property(const char* key, const char* value) {
    if (!key || !value) return false;
    return android::base::SetProperty(key, value);
}

bool gsid_check_external_storage_verity_allowed(void) {
    android::fs_mgr::Fstab fstab;
    if (!android::fs_mgr::ReadDefaultFstab(&fstab)) {
        return true;
    }
    auto entry = android::fs_mgr::GetEntryForMountPoint(&fstab, "/");
    if (!entry) {
        entry = android::fs_mgr::GetEntryForMountPoint(&fstab, "/system");
    }
    if (entry && entry->fs_mgr_flags.avb) {
        for (const auto& flag : entry->avb_keys) {
            (void)flag;
        }
    }
    // Check kernel cmdline / fstab for check_at_most_once
    std::string cmdline;
    if (android::base::ReadFileToString("/proc/cmdline", &cmdline)) {
        if (cmdline.find("check_at_most_once") != std::string::npos) {
            return false;
        }
    }
    return true;
}

bool gsid_dump_device_mapper_devices(GsidStringCallback cb, void* user_data) {
    if (!cb) return false;
    auto& dm = android::dm::DeviceMapper::Instance();
    std::vector<android::dm::DeviceMapper::DmBlockDevice> devices;
    if (!dm.GetAvailableDevices(&devices)) {
        return false;
    }
    std::ostringstream out;
    for (const auto& dev : devices) {
        out << dev.name() << " (" << dev.Major() << ":" << dev.Minor() << "):\n";
        std::vector<android::dm::DeviceMapper::TargetInfo> table;
        if (dm.GetTableInfo(dev.name(), &table)) {
            for (const auto& target : table) {
                out << "  " << target.spec.sector_start << " " << target.spec.length << " "
                    << target.spec.target_type << " " << target.data << "\n";
            }
        }
    }
    std::string s = out.str();
    cb(s.c_str(), user_data);
    return true;
}

int gsid_restorecon_metadata_files(const char* metadata_prefix) {
    if (!metadata_prefix) return -1;
    return selinux_android_restorecon(metadata_prefix, SELINUX_ANDROID_RESTORECON_RECURSE);
}

bool gsid_vold_destroy_dsu_metadata_key(const char* dsu_slot) {
    if (!dsu_slot) return false;
    auto sm = android::defaultServiceManager();
    if (!sm) return false;
    auto binder = sm->waitForService(android::String16("vold"));
    if (!binder) return false;
    auto vold = android::interface_cast<android::os::IVold>(binder);
    if (!vold) return false;
    auto status = vold->destroyDsuMetadataKey(std::string(dsu_slot));
    return status.isOk();
}

bool gsid_avb_footer_parse(const uint8_t* footer_bytes, size_t footer_len,
                           uint64_t* out_vbmeta_offset, uint64_t* out_vbmeta_size) {
    if (!footer_bytes || footer_len < sizeof(AvbFooter) || !out_vbmeta_offset || !out_vbmeta_size) {
        return false;
    }
    AvbFooter footer;
    if (!avb_footer_validate_and_byteswap(reinterpret_cast<const AvbFooter*>(footer_bytes),
                                          &footer)) {
        return false;
    }
    *out_vbmeta_offset = footer.vbmeta_offset;
    *out_vbmeta_size = footer.vbmeta_size;
    return true;
}

int gsid_avb_vbmeta_verify_and_extract_key(const uint8_t* vbmeta_bytes, size_t vbmeta_len,
                                           const uint8_t** out_key_ptr, size_t* out_key_len,
                                           uint8_t* out_sha1, size_t out_sha1_len) {
    if (!vbmeta_bytes || vbmeta_len == 0 || !out_key_ptr || !out_key_len || !out_sha1 ||
        out_sha1_len < SHA_DIGEST_LENGTH) {
        return -1;
    }
    const uint8_t* pk_data = nullptr;
    size_t pk_len = 0;
    AvbVBMetaVerifyResult res = avb_vbmeta_image_verify(vbmeta_bytes, vbmeta_len, &pk_data, &pk_len);
    if (res != AVB_VBMETA_VERIFY_RESULT_OK &&
        res != AVB_VBMETA_VERIFY_RESULT_OK_NOT_SIGNED) {
        return static_cast<int>(res);
    }
    *out_key_ptr = pk_data;
    *out_key_len = pk_len;
    if (pk_data && pk_len > 0) {
        SHA1(pk_data, pk_len, out_sha1);
    } else {
        std::memset(out_sha1, 0, SHA_DIGEST_LENGTH);
    }
    return 0;
}

}  // extern "C"
