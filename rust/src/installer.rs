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

//! Pure Rust port of `PartitionInstaller`.
//!
//! Fixes verified C++ bugs:
//! 1. `MapAshmem`: RAII `AshmemMapping` (`Drop` calls `munmap`), validates `size > 0`
//!    and `fstat(fd)`, and unmaps any previous mapping before re-mapping.
//! 2. `CommitGsiChunk`: uses `checked_div` (no div-by-zero when `size == 0`) and
//!    properly updates the `progress` throttle variable.
//! 3. `WipeWritable`: checks for null `ImageManager` and `get_block_device_size == 0`.

use std::ffi::{c_void, CString};
use std::os::unix::io::RawFd;
use std::ptr::NonNull;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use gsi_aidl_interface::aidl::android::gsi::{
    GsiProgress::GsiProgress,
    IGsiService::{
        INSTALL_ERROR_FILE_SYSTEM_CLUTTERED, INSTALL_ERROR_GENERIC, INSTALL_ERROR_NO_SPACE,
        INSTALL_OK, STATUS_COMPLETE, STATUS_NO_OPERATION, STATUS_WORKING,
    },
};

use crate::ffi::{
    self, ImageManagerHandle, MappedDeviceHandle, GSID_CREATE_IMAGE_DEFAULT,
    GSID_CREATE_IMAGE_READONLY,
};
use crate::paths::{get_backing_file, metadata_dir};
use crate::state::is_gsi_running;

const MAPPED_DEVICE_TIMEOUT_MS: u64 = 10_000;
const CHUNK_BLOCK_SIZE: usize = 4096;
const WIPE_ERASE_SIZE: u64 = 1024 * 1024;

pub struct ProgressTracker {
    pub should_abort: AtomicBool,
    pub progress: Mutex<GsiProgress>,
}

impl ProgressTracker {
    pub fn new() -> Self {
        Self {
            should_abort: AtomicBool::new(false),
            progress: Mutex::new(GsiProgress {
                step: String::new(),
                status: STATUS_NO_OPERATION,
                bytes_processed: 0,
                total_bytes: 0,
            }),
        }
    }

    pub fn start_async_operation(&self, step: &str, total_bytes: u64) {
        let mut guard = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        guard.step = step.to_string();
        guard.status = STATUS_WORKING;
        guard.bytes_processed = 0;
        guard.total_bytes = total_bytes as i64;
    }

    pub fn update_progress(&self, status: i32, bytes_processed: u64) {
        let mut guard = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        guard.status = status;
        guard.bytes_processed = if status == STATUS_COMPLETE {
            guard.total_bytes
        } else {
            bytes_processed as i64
        };
    }

    pub fn should_abort(&self) -> bool {
        self.should_abort.load(Ordering::Acquire)
    }

    pub fn snapshot(&self) -> GsiProgress {
        let guard = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        GsiProgress {
            step: guard.step.clone(),
            status: guard.status,
            bytes_processed: guard.bytes_processed,
            total_bytes: guard.total_bytes,
        }
    }
}

/// RAII wrapper around an `mmap(PROT_READ | PROT_WRITE, MAP_SHARED)` ashmem region.
pub struct AshmemMapping {
    ptr: NonNull<c_void>,
    size: usize,
}

// SAFETY: Access is serialized behind `ServiceState` mutex.
unsafe impl Send for AshmemMapping {}

impl AshmemMapping {
    pub fn new(fd: RawFd, size: usize) -> Option<Self> {
        if fd < 0 || size == 0 {
            return None;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return None;
        }
        if st.st_size < 0 || (st.st_size as u64) < (size as u64) {
            return None;
        }
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if mapped == libc::MAP_FAILED || mapped.is_null() {
            return None;
        }
        let ptr = NonNull::new(mapped)?;
        Some(Self { ptr, size })
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.ptr.as_ptr() as *const u8, self.size) }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.size
    }
}

impl Drop for AshmemMapping {
    fn drop(&mut self) {
        let _ = unsafe { libc::munmap(self.ptr.as_ptr(), self.size) };
    }
}

extern "C" fn create_image_progress_trampoline(
    bytes: u64,
    _total: u64,
    user_data: *mut c_void,
) -> bool {
    if user_data.is_null() {
        return true;
    }
    let tracker = unsafe { &*(user_data as *const ProgressTracker) };
    tracker.update_progress(STATUS_WORKING, bytes);
    !tracker.should_abort()
}

pub struct PartitionInstaller {
    tracker: Arc<ProgressTracker>,
    install_dir: String,
    name: String,
    #[allow(dead_code)]
    active_dsu: String,
    // Drop order matters: `system_device` must drop before `images`.
    system_device: Option<MappedDeviceHandle>,
    images: Option<ImageManagerHandle>,
    size: u64,
    read_only: bool,
    gsi_bytes_written: u64,
    ashmem: Option<AshmemMapping>,
    finished: bool,
    finished_status: i32,
}

impl PartitionInstaller {
    pub fn new(
        tracker: Arc<ProgressTracker>,
        install_dir: impl Into<String>,
        name: impl Into<String>,
        active_dsu: impl Into<String>,
        size: i64,
        read_only: bool,
    ) -> Self {
        let install_dir = install_dir.into();
        let name = name.into();
        let active_dsu = active_dsu.into();
        let meta = metadata_dir(&active_dsu);
        let meta_str = meta.to_string_lossy();
        let images = if size >= 0 {
            ImageManagerHandle::open(&meta_str, &install_dir)
        } else {
            None
        };
        let clamped_size = if size >= 0 { size as u64 } else { 0 };
        Self {
            tracker,
            install_dir,
            name,
            active_dsu,
            system_device: None,
            images,
            size: clamped_size,
            read_only,
            gsi_bytes_written: 0,
            ashmem: None,
            finished: false,
            finished_status: INSTALL_OK,
        }
    }

    pub fn install_dir(&self) -> &str {
        &self.install_dir
    }

    pub fn start_install(&mut self) -> i32 {
        let status = self.perform_sanity_checks();
        if status != INSTALL_OK {
            return status;
        }
        let status = self.preallocate();
        if status != INSTALL_OK {
            return status;
        }
        if !self.read_only {
            if !self.format() {
                return INSTALL_ERROR_GENERIC;
            }
        } else {
            let backing = get_backing_file(&self.name);
            let device = self
                .images
                .as_mut()
                .and_then(|mgr| MappedDeviceHandle::open(mgr, &backing, MAPPED_DEVICE_TIMEOUT_MS));
            if device.is_none() {
                return INSTALL_ERROR_GENERIC;
            }
            self.system_device = device;
            self.tracker.update_progress(STATUS_NO_OPERATION, 0);
        }
        INSTALL_OK
    }

    fn perform_sanity_checks(&self) -> i32 {
        if self.images.is_none() || is_gsi_running() {
            return INSTALL_ERROR_GENERIC;
        }
        let Ok(c_dir) = CString::new(self.install_dir.as_str()) else {
            return INSTALL_ERROR_GENERIC;
        };
        let mut sb: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c_dir.as_ptr(), &mut sb) } != 0 {
            return INSTALL_ERROR_GENERIC;
        }
        let free_space = match (sb.f_bavail as u64).checked_mul(sb.f_frsize as u64) {
            Some(v) => v,
            None => return INSTALL_ERROR_GENERIC,
        };
        if free_space <= self.size {
            return INSTALL_ERROR_NO_SPACE;
        }
        let Some(threshold) = Self::get_minimum_free_space_threshold(&self.install_dir) else {
            return INSTALL_ERROR_GENERIC;
        };
        let required = match self.size.checked_add(threshold) {
            Some(v) => v,
            None => return INSTALL_ERROR_FILE_SYSTEM_CLUTTERED,
        };
        if free_space < required {
            return INSTALL_ERROR_FILE_SYSTEM_CLUTTERED;
        }
        INSTALL_OK
    }

    fn preallocate(&mut self) -> i32 {
        let backing = get_backing_file(&self.name);
        let Some(mgr) = self.images.as_mut() else {
            return INSTALL_ERROR_GENERIC;
        };
        if !mgr.unmap_image_if_exists(&backing) {
            return INSTALL_ERROR_GENERIC;
        }
        if mgr.backing_image_exists(&backing) && !mgr.delete_image(&backing) {
            return INSTALL_ERROR_GENERIC;
        }
        let step = format!("create {}", self.name);
        self.tracker.start_async_operation(&step, self.size);
        if !self.create_image(&backing, self.size) {
            return INSTALL_ERROR_GENERIC;
        }
        self.tracker.update_progress(STATUS_COMPLETE, 0);
        INSTALL_OK
    }

    fn create_image(&mut self, name: &str, size: u64) -> bool {
        let Some(mgr) = self.images.as_mut() else {
            return false;
        };
        let mut flags = GSID_CREATE_IMAGE_DEFAULT;
        if self.read_only {
            flags |= GSID_CREATE_IMAGE_READONLY;
        }
        let tracker_ptr = Arc::as_ptr(&self.tracker) as *mut c_void;
        mgr.create_image(
            name,
            size,
            flags,
            Some(create_image_progress_trampoline),
            tracker_ptr,
        )
        .is_ok()
    }

    fn format(&mut self) -> bool {
        let backing = get_backing_file(&self.name);
        let Some(mgr) = self.images.as_mut() else {
            return false;
        };
        let Some(device) = MappedDeviceHandle::open(mgr, &backing, MAPPED_DEVICE_TIMEOUT_MS) else {
            return false;
        };
        let zeroes = [0u8; CHUNK_BLOCK_SIZE];
        ffi::write_fully(device.fd(), &zeroes).is_ok()
    }

    pub fn commit_gsi_chunk_from_stream(&mut self, stream_fd: RawFd, bytes: i64) -> bool {
        let step = format!("write {}", self.name);
        self.tracker.start_async_operation(&step, self.size);

        if bytes < 0 {
            return false;
        }

        let mut buffer = [0u8; CHUNK_BLOCK_SIZE];
        let mut progress: i64 = -1;
        let mut remaining = bytes as u64;

        while remaining > 0 {
            let max_to_read = remaining.min(CHUNK_BLOCK_SIZE as u64) as usize;
            let n = match ffi::read_retry(stream_fd, &mut buffer[..max_to_read]) {
                Ok(0) | Err(_) => return false,
                Ok(n) => n,
            };
            if !self.commit_gsi_chunk_slice(&buffer[..n]) {
                return false;
            }
            remaining = match remaining.checked_sub(n as u64) {
                Some(v) => v,
                None => return false,
            };

            let written = self.size.saturating_sub(remaining);
            let new_progress = written
                .saturating_mul(1000)
                .checked_div(self.size)
                .map(|p| p as i64)
                .unwrap_or(1000);
            if new_progress != progress {
                progress = new_progress;
                self.tracker.update_progress(STATUS_WORKING, written);
            }
        }

        self.tracker.update_progress(STATUS_COMPLETE, self.size);
        true
    }

    pub fn commit_gsi_chunk_slice(&mut self, data: &[u8]) -> bool {
        let remaining_image = match self.size.checked_sub(self.gsi_bytes_written) {
            Some(v) => v,
            None => return false,
        };
        if (data.len() as u64) > remaining_image {
            return false;
        }
        if self.tracker.should_abort() {
            return false;
        }
        let Some(device) = self.system_device.as_ref() else {
            return false;
        };
        if ffi::write_fully(device.fd(), data).is_err() {
            return false;
        }
        self.gsi_bytes_written = match self.gsi_bytes_written.checked_add(data.len() as u64) {
            Some(v) => v,
            None => return false,
        };
        true
    }

    pub fn map_ashmem(&mut self, fd: RawFd, size: usize) -> bool {
        self.unmap_ashmem();
        let Some(mapping) = AshmemMapping::new(fd, size) else {
            return false;
        };
        self.ashmem = Some(mapping);
        true
    }

    pub fn unmap_ashmem(&mut self) {
        self.ashmem = None;
    }

    pub fn commit_gsi_chunk_from_ashmem(&mut self, bytes: usize) -> bool {
        let Some(mapping) = self.ashmem.as_ref() else {
            return false;
        };
        if bytes > mapping.len() {
            return false;
        }
        let remaining_image = match self.size.checked_sub(self.gsi_bytes_written) {
            Some(v) => v,
            None => return false,
        };
        if (bytes as u64) > remaining_image {
            return false;
        }
        if self.tracker.should_abort() {
            return false;
        }
        let Some(device) = self.system_device.as_ref() else {
            return false;
        };
        if ffi::write_fully(device.fd(), &mapping.as_slice()[..bytes]).is_err() {
            return false;
        }
        self.gsi_bytes_written = match self.gsi_bytes_written.checked_add(bytes as u64) {
            Some(v) => v,
            None => return false,
        };
        if self.is_finished_writing() {
            self.unmap_ashmem();
        }
        true
    }

    pub fn get_partition_fd(&self) -> RawFd {
        self.system_device.as_ref().map_or(-1, |d| d.fd())
    }

    #[inline]
    pub fn is_finished_writing(&self) -> bool {
        self.gsi_bytes_written == self.size
    }

    fn check_install_state(&self) -> i32 {
        if self.read_only && !self.is_finished_writing() {
            return INSTALL_ERROR_GENERIC;
        }
        if let Some(device) = self.system_device.as_ref() {
            if unsafe { libc::fsync(device.fd()) } != 0 {
                return INSTALL_ERROR_GENERIC;
            }
        }
        let Some(mgr) = self.images.as_ref() else {
            return INSTALL_ERROR_GENERIC;
        };
        if !mgr.validate() {
            return INSTALL_ERROR_GENERIC;
        }
        INSTALL_OK
    }

    pub fn finish_install(&mut self) -> i32 {
        if self.finished {
            return self.finished_status;
        }
        self.finished = true;
        self.finished_status = self.check_install_state();
        self.system_device = None;
        if self.finished_status != INSTALL_OK {
            if let Some(mgr) = self.images.as_mut() {
                let backing = get_backing_file(&self.name);
                if mgr.is_image_mapped(&backing) {
                    mgr.unmap_image(&backing);
                }
                mgr.delete_image(&backing);
            }
        }
        self.finished_status
    }

    pub fn wipe_writable(active_dsu: &str, install_dir: &str, name: &str) -> i32 {
        let meta = metadata_dir(active_dsu);
        let meta_str = meta.to_string_lossy();
        let Some(mut mgr) = ImageManagerHandle::open(&meta_str, install_dir) else {
            return INSTALL_ERROR_GENERIC;
        };
        let Some(device) = MappedDeviceHandle::open(&mut mgr, name, MAPPED_DEVICE_TIMEOUT_MS)
        else {
            return INSTALL_ERROR_GENERIC;
        };
        let Some(dev_size) = ffi::get_block_device_size(device.fd()) else {
            return INSTALL_ERROR_GENERIC;
        };
        if dev_size == 0 {
            return INSTALL_ERROR_GENERIC;
        }

        let erase_size = WIPE_ERASE_SIZE.min(dev_size);
        let zeroes = [0u8; CHUNK_BLOCK_SIZE];
        let mut written: u64 = 0;
        while written < erase_size {
            let chunk = (erase_size - written).min(zeroes.len() as u64) as usize;
            if ffi::write_fully(device.fd(), &zeroes[..chunk]).is_err() {
                return INSTALL_ERROR_GENERIC;
            }
            written += chunk as u64;
        }
        INSTALL_OK
    }

    pub fn get_minimum_free_space_threshold(install_dir: &str) -> Option<u64> {
        if !install_dir.starts_with("/data")
            || ffi::get_bool_property("ro.hardware.virtual_device", false)
            || !ffi::get_bool_property("ro.virtual_ab.enabled", false)
        {
            return Some(0);
        }
        ffi::get_super_partition_size()
    }
}

impl Drop for PartitionInstaller {
    fn drop(&mut self) {
        let _ = self.finish_install();
        self.unmap_ashmem();
    }
}
