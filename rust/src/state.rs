// Copyright (C) 2026 The Yasvara OS Project
// Copyright (C) 2019 The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! DSU installation metadata state management.

use std::fs;
use std::path::Path;

use crate::ffi::{self, ImageManagerHandle};
use crate::paths::{
    complete_indication_file, dsu_install_dir_file, get_dsu_slot, metadata_dir,
    DEFAULT_DSU_IMAGE_FOLDER, DSU_ACTIVE_FILE, DSU_INSTALL_STATUS_FILE, DSU_METADATA_PREFIX,
    DSU_ONE_SHOT_BOOT_FILE, GSI_BOOTED_INDICATOR_FILE,
};

pub const GSI_INSTALLED_PROP: &str = "gsid.image_installed";
pub const ANDROID_RB_PROPERTY: &str = "sys.powerctl";

pub const INSTALL_STATUS_OK: &str = "ok";
pub const INSTALL_STATUS_WIPE: &str = "wipe";
pub const INSTALL_STATUS_DISABLED: &str = "disabled";

pub fn is_gsi_running() -> bool {
    fs::symlink_metadata(GSI_BOOTED_INDICATOR_FILE)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

pub fn is_gsi_installed() -> bool {
    Path::new(DSU_INSTALL_STATUS_FILE).exists()
}

pub fn get_install_status() -> Option<String> {
    fs::read_to_string(DSU_INSTALL_STATUS_FILE).ok()
}

pub fn get_active_dsu() -> Option<String> {
    fs::read_to_string(DSU_ACTIVE_FILE).ok()
}

pub fn disable_gsi() -> bool {
    fs::write(DSU_INSTALL_STATUS_FILE, INSTALL_STATUS_DISABLED).is_ok()
}

pub fn uninstall_gsi() -> bool {
    fs::write(DSU_INSTALL_STATUS_FILE, INSTALL_STATUS_WIPE).is_ok()
}

pub fn reset_boot_attempt_counter() -> bool {
    if fs::write(DSU_INSTALL_STATUS_FILE, "0").is_err() {
        log::error!("Failed to write {DSU_INSTALL_STATUS_FILE}");
        return false;
    }
    ffi::set_property(GSI_INSTALLED_PROP, "1");
    true
}

pub fn set_boot_mode(one_shot: bool) -> bool {
    if one_shot {
        if fs::write(DSU_ONE_SHOT_BOOT_FILE, "1").is_err() {
            log::error!("Failed to write {DSU_ONE_SHOT_BOOT_FILE}");
            return false;
        }
    } else if Path::new(DSU_ONE_SHOT_BOOT_FILE).exists() {
        if let Err(e) = fs::remove_file(DSU_ONE_SHOT_BOOT_FILE) {
            log::error!("Failed to remove {DSU_ONE_SHOT_BOOT_FILE}: {e}");
            return false;
        }
    }
    true
}

pub fn is_installation_complete(dsu_slot: &str) -> bool {
    if !is_gsi_installed() {
        return false;
    }
    fs::read_to_string(complete_indication_file(dsu_slot))
        .map(|s| s == "OK")
        .unwrap_or(false)
}

pub fn get_installed_dsu_slots() -> Vec<String> {
    let mut slots = Vec::new();
    let Ok(entries) = fs::read_dir(DSU_METADATA_PREFIX) else {
        return slots;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        if Path::new(&dsu_install_dir_file(&name)).exists() {
            slots.push(name);
        }
    }
    slots
}

pub fn get_installed_image_dir() -> String {
    if let Some(active_dsu) = get_active_dsu() {
        if let Ok(dir) = fs::read_to_string(dsu_install_dir_file(&active_dsu)) {
            return dir;
        }
    }
    DEFAULT_DSU_IMAGE_FOLDER.to_string()
}

pub fn remove_gsi_files(install_dir: &str) -> bool {
    let dsu_slot = get_dsu_slot(install_dir);
    let mut ok = true;
    if !dsu_slot.is_empty() {
        let meta = metadata_dir(&dsu_slot);
        let meta_str = meta.to_string_lossy();
        if let Some(mut mgr) = ImageManagerHandle::open(&meta_str, install_dir) {
            if !mgr.remove_all_images() {
                ok = false;
            }
        }
        let _ = ffi::vold_destroy_dsu_metadata_key(&dsu_slot);
        if meta.exists() {
            if let Err(e) = fs::remove_dir_all(&meta) {
                log::warn!("Failed to remove {}: {e}", meta.display());
                ok = false;
            }
        }
    }
    let _ = fs::remove_file(DSU_ACTIVE_FILE);
    let _ = fs::remove_file(DSU_ONE_SHOT_BOOT_FILE);
    let _ = fs::remove_file(DSU_INSTALL_STATUS_FILE);
    ffi::set_property(GSI_INSTALLED_PROP, "0");
    ok
}
