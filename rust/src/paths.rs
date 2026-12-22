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

//! DSU/GSI path helpers and O_NOFOLLOW canonicalization.

use std::ffi::CString;
use std::fs;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

pub const DSU_METADATA_PREFIX: &str = "/metadata/gsi/dsu/";
pub const IMAGE_METADATA_PREFIX: &str = "/metadata/gsi/";
pub const IMAGE_DATA_PREFIX: &str = "/data/gsi/";
pub const DEFAULT_DSU_IMAGE_FOLDER: &str = "/data/gsi/dsu/";
pub const DSU_SD_PREFIX: &str = "/mnt/media_rw/";
pub const DSU_METADATA_KEY_DIR_PREFIX: &str = "/metadata/vold/metadata_encryption/dsu/";

pub const GSI_BOOTED_INDICATOR_FILE: &str = "/metadata/gsi/dsu/booted";
pub const DSU_ACTIVE_FILE: &str = "/metadata/gsi/dsu/active";
pub const DSU_ONE_SHOT_BOOT_FILE: &str = "/metadata/gsi/dsu/one_shot_boot";
pub const DSU_INSTALL_STATUS_FILE: &str = "/metadata/gsi/dsu/install_status";

const RESERVED_SLOT_NAMES: &[&str] = &[
    "booted",
    "active",
    "lp_names",
    "install_status",
    "one_shot_boot",
    "avb",
    "avb_enforce",
];

pub fn get_backing_file(partition_name: &str) -> String {
    format!("{partition_name}_gsi")
}

pub fn metadata_dir(dsu_slot: &str) -> PathBuf {
    PathBuf::from(format!("{DSU_METADATA_PREFIX}{dsu_slot}"))
}

pub fn dsu_install_dir_file(dsu_slot: &str) -> String {
    format!("{DSU_METADATA_PREFIX}{dsu_slot}/install_dir")
}

pub fn dsu_metadata_key_dir_file(dsu_slot: &str) -> String {
    format!("{DSU_METADATA_PREFIX}{dsu_slot}/metadata_encryption_dir")
}

pub fn default_dsu_metadata_key_dir(dsu_slot: &str) -> String {
    format!("{DSU_METADATA_KEY_DIR_PREFIX}{dsu_slot}")
}

pub fn complete_indication_file(dsu_slot: &str) -> String {
    format!("{DSU_METADATA_PREFIX}{dsu_slot}/complete")
}

pub fn get_dsu_slot(install_dir: &str) -> String {
    Path::new(install_dir.trim_end_matches('/'))
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

pub fn is_valid_slot_name(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return false;
    }
    !RESERVED_SLOT_NAMES.contains(&name)
}

/// Walks every path component using `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
/// and verifies the resolved `/proc/self/fd/<fd>` path starts with one of `allowed_prefixes`.
pub fn open_dir_nofollow_canonical(path: &str, allowed_prefixes: &[&str]) -> Result<String, String> {
    if path.is_empty() || path.contains('\0') || !path.starts_with('/') {
        return Err("Invalid path".to_string());
    }
    let root_c = CString::new("/").unwrap();
    let root_fd = unsafe {
        libc::open(root_c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
    };
    if root_fd < 0 {
        return Err("Failed to open root dir".to_string());
    }
    let mut current_fd = unsafe { OwnedFd::from_raw_fd(root_fd) };

    for component in path.split('/').filter(|c| !c.is_empty()) {
        if component == "." {
            continue;
        }
        if component == ".." {
            return Err("Path traversal rejected".to_string());
        }
        let c_comp = CString::new(component).map_err(|_| "Invalid path component".to_string())?;
        let next_fd = unsafe {
            libc::openat(
                current_fd.as_raw_fd(),
                c_comp.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            return Err(format!("O_NOFOLLOW openat failed for '{component}'"));
        }
        current_fd = unsafe { OwnedFd::from_raw_fd(next_fd) };
    }

    let proc_link = format!("/proc/self/fd/{}", current_fd.as_raw_fd());
    let canonical = fs::read_link(&proc_link)
        .map_err(|e| format!("readlink {proc_link} failed: {e}"))?
        .to_string_lossy()
        .into_owned();

    if !allowed_prefixes.iter().any(|prefix| canonical.starts_with(prefix)) {
        return Err("Invalid path prefix".to_string());
    }
    Ok(canonical)
}
