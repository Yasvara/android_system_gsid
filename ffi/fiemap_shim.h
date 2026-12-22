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
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct GsidImageManager GsidImageManager;
typedef struct GsidMappedDevice GsidMappedDevice;

typedef bool (*GsidProgressCallback)(uint64_t bytes, uint64_t total, void* user_data);
typedef void (*GsidStringCallback)(const char* str, void* user_data);

enum {
    GSID_CREATE_IMAGE_DEFAULT = 0,
    GSID_CREATE_IMAGE_READONLY = 1,
    GSID_CREATE_IMAGE_ZERO_FILL = 2,
};

/* ImageManager wrappers */
GsidImageManager* gsid_image_manager_open(const char* metadata_dir, const char* data_dir);
void gsid_image_manager_close(GsidImageManager* manager);
bool gsid_image_manager_create_image(GsidImageManager* manager, const char* name, uint64_t size,
                                     int flags, GsidProgressCallback cb, void* user_data,
                                     int32_t* out_error_code, char* err_buf, size_t err_buf_len);
bool gsid_image_manager_delete_image(GsidImageManager* manager, const char* name);
bool gsid_image_manager_backing_image_exists(const GsidImageManager* manager, const char* name);
bool gsid_image_manager_is_image_mapped(const GsidImageManager* manager, const char* name);
bool gsid_image_manager_map_image_device(GsidImageManager* manager, const char* name,
                                         uint64_t timeout_ms, char* out_path, size_t out_path_len);
bool gsid_image_manager_unmap_image(GsidImageManager* manager, const char* name);
bool gsid_image_manager_unmap_image_if_exists(GsidImageManager* manager, const char* name);
bool gsid_image_manager_validate(const GsidImageManager* manager);
void gsid_image_manager_get_all_backing_images(const GsidImageManager* manager,
                                               GsidStringCallback cb, void* user_data);
bool gsid_image_manager_zero_fill_new_image(GsidImageManager* manager, const char* name,
                                            uint64_t bytes, int32_t* out_error_code,
                                            char* err_buf, size_t err_buf_len);
bool gsid_image_manager_remove_all_images(GsidImageManager* manager);
bool gsid_image_manager_disable_image(GsidImageManager* manager, const char* name);
bool gsid_image_manager_remove_disabled_images(GsidImageManager* manager);
bool gsid_image_manager_is_image_disabled(const GsidImageManager* manager, const char* name);
bool gsid_image_manager_get_mapped_image_device(const GsidImageManager* manager, const char* name,
                                                char* out_path, size_t out_path_len);

/* MappedDevice wrappers (must be closed before its parent GsidImageManager) */
GsidMappedDevice* gsid_mapped_device_open(GsidImageManager* manager, const char* name,
                                          uint64_t timeout_ms);
void gsid_mapped_device_close(GsidMappedDevice* device);
int gsid_mapped_device_fd(const GsidMappedDevice* device);

/* Block device / fs_mgr / property / dm helpers */
bool gsid_get_block_device_size(int fd, uint64_t* out_size);
bool gsid_get_super_partition_size(uint64_t* out_size);
bool gsid_get_bool_property(const char* key, bool default_value);
bool gsid_set_property(const char* key, const char* value);
bool gsid_check_external_storage_verity_allowed(void);
bool gsid_dump_device_mapper_devices(GsidStringCallback cb, void* user_data);

/* SELinux & vold helpers */
int gsid_restorecon_metadata_files(const char* metadata_prefix);
bool gsid_vold_destroy_dsu_metadata_key(const char* dsu_slot);

/* libavb + SHA1 helpers (used by rust/src/avb.rs) */
bool gsid_avb_footer_parse(const uint8_t* footer_bytes, size_t footer_len,
                           uint64_t* out_vbmeta_offset, uint64_t* out_vbmeta_size);
int gsid_avb_vbmeta_verify_and_extract_key(const uint8_t* vbmeta_bytes, size_t vbmeta_len,
                                           const uint8_t** out_key_ptr, size_t* out_key_len,
                                           uint8_t* out_sha1, size_t out_sha1_len);

#ifdef __cplusplus
}  // extern "C"
#endif
