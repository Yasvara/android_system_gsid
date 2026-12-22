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

//! Safe RAII FFI wrappers around `libgsid_fiemap_shim` and POSIX I/O helpers.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::io;
use std::os::unix::io::RawFd;
use std::ptr::NonNull;

pub const GSID_CREATE_IMAGE_DEFAULT: c_int = 0;
pub const GSID_CREATE_IMAGE_READONLY: c_int = 1;
#[allow(dead_code)]
pub const GSID_CREATE_IMAGE_ZERO_FILL: c_int = 2;

pub type GsidProgressCallback = extern "C" fn(bytes: u64, total: u64, user_data: *mut c_void) -> bool;
pub type GsidStringCallback = extern "C" fn(s: *const c_char, user_data: *mut c_void);

#[repr(C)]
pub struct GsidImageManager {
    _private: [u8; 0],
}

#[repr(C)]
pub struct GsidMappedDevice {
    _private: [u8; 0],
}

extern "C" {
    pub fn gsid_image_manager_open(
        metadata_dir: *const c_char,
        data_dir: *const c_char,
    ) -> *mut GsidImageManager;
    pub fn gsid_image_manager_close(manager: *mut GsidImageManager);
    pub fn gsid_image_manager_create_image(
        manager: *mut GsidImageManager,
        name: *const c_char,
        size: u64,
        flags: c_int,
        cb: Option<GsidProgressCallback>,
        user_data: *mut c_void,
        out_error_code: *mut i32,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> bool;
    pub fn gsid_image_manager_delete_image(
        manager: *mut GsidImageManager,
        name: *const c_char,
    ) -> bool;
    pub fn gsid_image_manager_backing_image_exists(
        manager: *const GsidImageManager,
        name: *const c_char,
    ) -> bool;
    pub fn gsid_image_manager_is_image_mapped(
        manager: *const GsidImageManager,
        name: *const c_char,
    ) -> bool;
    pub fn gsid_image_manager_map_image_device(
        manager: *mut GsidImageManager,
        name: *const c_char,
        timeout_ms: u64,
        out_path: *mut c_char,
        out_path_len: usize,
    ) -> bool;
    pub fn gsid_image_manager_unmap_image(
        manager: *mut GsidImageManager,
        name: *const c_char,
    ) -> bool;
    pub fn gsid_image_manager_unmap_image_if_exists(
        manager: *mut GsidImageManager,
        name: *const c_char,
    ) -> bool;
    pub fn gsid_image_manager_validate(manager: *const GsidImageManager) -> bool;
    pub fn gsid_image_manager_get_all_backing_images(
        manager: *const GsidImageManager,
        cb: GsidStringCallback,
        user_data: *mut c_void,
    );
    pub fn gsid_image_manager_zero_fill_new_image(
        manager: *mut GsidImageManager,
        name: *const c_char,
        bytes: u64,
        out_error_code: *mut i32,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> bool;
    pub fn gsid_image_manager_remove_all_images(manager: *mut GsidImageManager) -> bool;
    pub fn gsid_image_manager_disable_image(
        manager: *mut GsidImageManager,
        name: *const c_char,
    ) -> bool;
    pub fn gsid_image_manager_remove_disabled_images(manager: *mut GsidImageManager) -> bool;
    pub fn gsid_image_manager_is_image_disabled(
        manager: *const GsidImageManager,
        name: *const c_char,
    ) -> bool;
    pub fn gsid_image_manager_get_mapped_image_device(
        manager: *const GsidImageManager,
        name: *const c_char,
        out_path: *mut c_char,
        out_path_len: usize,
    ) -> bool;

    pub fn gsid_mapped_device_open(
        manager: *mut GsidImageManager,
        name: *const c_char,
        timeout_ms: u64,
    ) -> *mut GsidMappedDevice;
    pub fn gsid_mapped_device_close(device: *mut GsidMappedDevice);
    pub fn gsid_mapped_device_fd(device: *const GsidMappedDevice) -> c_int;

    pub fn gsid_get_block_device_size(fd: c_int, out_size: *mut u64) -> bool;
    pub fn gsid_get_super_partition_size(out_size: *mut u64) -> bool;
    pub fn gsid_get_bool_property(key: *const c_char, default_value: bool) -> bool;
    pub fn gsid_set_property(key: *const c_char, value: *const c_char) -> bool;
    pub fn gsid_check_external_storage_verity_allowed() -> bool;
    pub fn gsid_dump_device_mapper_devices(cb: GsidStringCallback, user_data: *mut c_void) -> bool;

    pub fn gsid_restorecon_metadata_files(metadata_prefix: *const c_char) -> c_int;
    pub fn gsid_vold_destroy_dsu_metadata_key(dsu_slot: *const c_char) -> bool;

    pub fn gsid_avb_footer_parse(
        footer_bytes: *const u8,
        footer_len: usize,
        out_vbmeta_offset: *mut u64,
        out_vbmeta_size: *mut u64,
    ) -> bool;
    pub fn gsid_avb_vbmeta_verify_and_extract_key(
        vbmeta_bytes: *const u8,
        vbmeta_len: usize,
        out_key_ptr: *mut *const u8,
        out_key_len: *mut usize,
        out_sha1: *mut u8,
        out_sha1_len: usize,
    ) -> c_int;
}

pub struct ImageManagerHandle {
    ptr: NonNull<GsidImageManager>,
}

// SAFETY: Access to `ImageManagerHandle` is always serialized behind a `Mutex`.
unsafe impl Send for ImageManagerHandle {}

impl ImageManagerHandle {
    pub fn open(metadata_dir: &str, data_dir: &str) -> Option<Self> {
        let c_meta = CString::new(metadata_dir).ok()?;
        let c_data = CString::new(data_dir).ok()?;
        let raw = unsafe { gsid_image_manager_open(c_meta.as_ptr(), c_data.as_ptr()) };
        NonNull::new(raw).map(|ptr| Self { ptr })
    }

    pub fn as_ptr(&self) -> *mut GsidImageManager {
        self.ptr.as_ptr()
    }

    pub fn create_image(
        &mut self,
        name: &str,
        size: u64,
        flags: c_int,
        cb: Option<GsidProgressCallback>,
        user_data: *mut c_void,
    ) -> Result<(), (i32, String)> {
        let c_name = CString::new(name).map_err(|_| (1, "invalid name".to_string()))?;
        let mut err_code: i32 = 1;
        let mut err_buf = vec![0u8; 512];
        let ok = unsafe {
            gsid_image_manager_create_image(
                self.ptr.as_ptr(),
                c_name.as_ptr(),
                size,
                flags,
                cb,
                user_data,
                &mut err_code,
                err_buf.as_mut_ptr().cast::<c_char>(),
                err_buf.len(),
            )
        };
        if ok {
            Ok(())
        } else {
            Err((err_code, c_buf_to_string(&err_buf)))
        }
    }

    pub fn delete_image(&mut self, name: &str) -> bool {
        let Ok(c_name) = CString::new(name) else {
            return false;
        };
        unsafe { gsid_image_manager_delete_image(self.ptr.as_ptr(), c_name.as_ptr()) }
    }

    pub fn backing_image_exists(&self, name: &str) -> bool {
        let Ok(c_name) = CString::new(name) else {
            return false;
        };
        unsafe { gsid_image_manager_backing_image_exists(self.ptr.as_ptr(), c_name.as_ptr()) }
    }

    pub fn is_image_mapped(&self, name: &str) -> bool {
        let Ok(c_name) = CString::new(name) else {
            return false;
        };
        unsafe { gsid_image_manager_is_image_mapped(self.ptr.as_ptr(), c_name.as_ptr()) }
    }

    pub fn map_image_device(&mut self, name: &str, timeout_ms: u64) -> Option<String> {
        let c_name = CString::new(name).ok()?;
        let mut path_buf = vec![0u8; libc::PATH_MAX as usize];
        let ok = unsafe {
            gsid_image_manager_map_image_device(
                self.ptr.as_ptr(),
                c_name.as_ptr(),
                timeout_ms,
                path_buf.as_mut_ptr().cast::<c_char>(),
                path_buf.len(),
            )
        };
        if ok {
            Some(c_buf_to_string(&path_buf))
        } else {
            None
        }
    }

    pub fn unmap_image(&mut self, name: &str) -> bool {
        let Ok(c_name) = CString::new(name) else {
            return false;
        };
        unsafe { gsid_image_manager_unmap_image(self.ptr.as_ptr(), c_name.as_ptr()) }
    }

    pub fn unmap_image_if_exists(&mut self, name: &str) -> bool {
        let Ok(c_name) = CString::new(name) else {
            return false;
        };
        unsafe { gsid_image_manager_unmap_image_if_exists(self.ptr.as_ptr(), c_name.as_ptr()) }
    }

    pub fn validate(&self) -> bool {
        unsafe { gsid_image_manager_validate(self.ptr.as_ptr()) }
    }

    pub fn get_all_backing_images(&self) -> Vec<String> {
        extern "C" fn push_str(s: *const c_char, user_data: *mut c_void) {
            if s.is_null() || user_data.is_null() {
                return;
            }
            let out = unsafe { &mut *(user_data as *mut Vec<String>) };
            let text = unsafe { CStr::from_ptr(s) }.to_string_lossy().into_owned();
            out.push(text);
        }
        let mut images = Vec::new();
        unsafe {
            gsid_image_manager_get_all_backing_images(
                self.ptr.as_ptr(),
                push_str,
                (&mut images as *mut Vec<String>).cast::<c_void>(),
            );
        }
        images
    }

    pub fn zero_fill_new_image(&mut self, name: &str, bytes: u64) -> Result<(), (i32, String)> {
        let c_name = CString::new(name).map_err(|_| (1, "invalid name".to_string()))?;
        let mut err_code: i32 = 1;
        let mut err_buf = vec![0u8; 512];
        let ok = unsafe {
            gsid_image_manager_zero_fill_new_image(
                self.ptr.as_ptr(),
                c_name.as_ptr(),
                bytes,
                &mut err_code,
                err_buf.as_mut_ptr().cast::<c_char>(),
                err_buf.len(),
            )
        };
        if ok {
            Ok(())
        } else {
            Err((err_code, c_buf_to_string(&err_buf)))
        }
    }

    pub fn remove_all_images(&mut self) -> bool {
        unsafe { gsid_image_manager_remove_all_images(self.ptr.as_ptr()) }
    }

    pub fn disable_image(&mut self, name: &str) -> bool {
        let Ok(c_name) = CString::new(name) else {
            return false;
        };
        unsafe { gsid_image_manager_disable_image(self.ptr.as_ptr(), c_name.as_ptr()) }
    }

    pub fn remove_disabled_images(&mut self) -> bool {
        unsafe { gsid_image_manager_remove_disabled_images(self.ptr.as_ptr()) }
    }

    pub fn is_image_disabled(&self, name: &str) -> bool {
        let Ok(c_name) = CString::new(name) else {
            return false;
        };
        unsafe { gsid_image_manager_is_image_disabled(self.ptr.as_ptr(), c_name.as_ptr()) }
    }

    pub fn get_mapped_image_device(&self, name: &str) -> Option<String> {
        let c_name = CString::new(name).ok()?;
        let mut path_buf = vec![0u8; libc::PATH_MAX as usize];
        let ok = unsafe {
            gsid_image_manager_get_mapped_image_device(
                self.ptr.as_ptr(),
                c_name.as_ptr(),
                path_buf.as_mut_ptr().cast::<c_char>(),
                path_buf.len(),
            )
        };
        if ok {
            Some(c_buf_to_string(&path_buf))
        } else {
            None
        }
    }
}

impl Drop for ImageManagerHandle {
    fn drop(&mut self) {
        unsafe { gsid_image_manager_close(self.ptr.as_ptr()) };
    }
}

pub struct MappedDeviceHandle {
    ptr: NonNull<GsidMappedDevice>,
}

// SAFETY: Access is serialized behind `ServiceState` / `ImageService` mutex.
unsafe impl Send for MappedDeviceHandle {}

impl MappedDeviceHandle {
    pub fn open(manager: &mut ImageManagerHandle, name: &str, timeout_ms: u64) -> Option<Self> {
        let c_name = CString::new(name).ok()?;
        let raw = unsafe { gsid_mapped_device_open(manager.as_ptr(), c_name.as_ptr(), timeout_ms) };
        NonNull::new(raw).map(|ptr| Self { ptr })
    }

    pub fn fd(&self) -> RawFd {
        unsafe { gsid_mapped_device_fd(self.ptr.as_ptr()) }
    }
}

impl Drop for MappedDeviceHandle {
    fn drop(&mut self) {
        unsafe { gsid_mapped_device_close(self.ptr.as_ptr()) };
    }
}

pub fn get_block_device_size(fd: RawFd) -> Option<u64> {
    let mut size: u64 = 0;
    if unsafe { gsid_get_block_device_size(fd, &mut size) } {
        Some(size)
    } else {
        None
    }
}

pub fn get_super_partition_size() -> Option<u64> {
    let mut size: u64 = 0;
    if unsafe { gsid_get_super_partition_size(&mut size) } {
        Some(size)
    } else {
        None
    }
}

pub fn get_bool_property(key: &str, default_value: bool) -> bool {
    let Ok(c_key) = CString::new(key) else {
        return default_value;
    };
    unsafe { gsid_get_bool_property(c_key.as_ptr(), default_value) }
}

pub fn set_property(key: &str, value: &str) {
    if let (Ok(c_key), Ok(c_val)) = (CString::new(key), CString::new(value)) {
        unsafe { gsid_set_property(c_key.as_ptr(), c_val.as_ptr()) };
    }
}

pub fn restorecon_metadata_files(prefix: &str) {
    if let Ok(c_prefix) = CString::new(prefix) {
        unsafe { gsid_restorecon_metadata_files(c_prefix.as_ptr()) };
    }
}

pub fn vold_destroy_dsu_metadata_key(dsu_slot: &str) -> bool {
    let Ok(c_slot) = CString::new(dsu_slot) else {
        return false;
    };
    unsafe { gsid_vold_destroy_dsu_metadata_key(c_slot.as_ptr()) }
}

pub fn check_external_storage_verity_allowed() -> bool {
    unsafe { gsid_check_external_storage_verity_allowed() }
}

pub fn dump_device_mapper_devices() -> Option<String> {
    extern "C" fn capture(s: *const c_char, user_data: *mut c_void) {
        if s.is_null() || user_data.is_null() {
            return;
        }
        let out = unsafe { &mut *(user_data as *mut String) };
        out.push_str(&unsafe { CStr::from_ptr(s) }.to_string_lossy());
    }
    let mut out = String::new();
    let ok = unsafe {
        gsid_dump_device_mapper_devices(capture, (&mut out as *mut String).cast::<c_void>())
    };
    if ok {
        Some(out)
    } else {
        None
    }
}

pub fn c_buf_to_string(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

pub fn read_retry(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

pub fn write_fully(fd: RawFd, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let rc = unsafe { libc::write(fd, data.as_ptr().cast::<c_void>(), data.len()) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short write"));
        }
        data = &data[rc as usize..];
    }
    Ok(())
}

pub fn read_fully_at_offset(fd: RawFd, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        let rc = unsafe {
            libc::pread64(
                fd,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len(),
                offset as libc::off64_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF"));
        }
        let n = rc as usize;
        offset = offset.saturating_add(n as u64);
        buf = &mut buf[n..];
    }
    Ok(())
}
