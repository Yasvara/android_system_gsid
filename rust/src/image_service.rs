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

//! Pure Rust `IImageService` binder implementation.

use std::ffi::c_void;
use std::fs::OpenOptions;
use std::os::unix::io::AsRawFd;
use std::sync::{Arc, Mutex};

use binder::{ExceptionCode, Interface, Result as BinderResult, Status, Strong, ThreadState};
use gsi_aidl_interface::aidl::android::gsi::{
    AvbPublicKey::AvbPublicKey,
    IImageService::{IImageService, IMAGE_ERROR, IMAGE_OK},
    IProgressCallback::IProgressCallback,
    MappedImage::MappedImage,
};

use crate::avb::get_avb_public_key_from_fd;
use crate::ffi::{ImageManagerHandle, MappedDeviceHandle};

const FIEMAP_ERROR: i32 = 1;
const MAPPED_DEVICE_TIMEOUT_MS: u64 = 10_000;

pub struct ImageService {
    uid: u32,
    service_lock: Arc<Mutex<()>>,
    manager: Mutex<ImageManagerHandle>,
}

impl ImageService {
    pub fn new(uid: u32, service_lock: Arc<Mutex<()>>, manager: ImageManagerHandle) -> Self {
        Self {
            uid,
            service_lock,
            manager: Mutex::new(manager),
        }
    }

    fn check_uid(&self) -> BinderResult<()> {
        let caller = ThreadState::get_calling_uid();
        if caller != self.uid {
            return Err(Status::new_exception_str(
                ExceptionCode::SECURITY,
                Some(&format!("UID {caller} is not allowed")),
            ));
        }
        Ok(())
    }
}

fn service_err(msg: &str, code: i32) -> Status {
    Status::new_service_specific_error_str(code, Some(msg))
}

extern "C" fn binder_progress_trampoline(
    bytes: u64,
    total: u64,
    user_data: *mut c_void,
) -> bool {
    if user_data.is_null() {
        return true;
    }
    let cb = unsafe { &*(user_data as *const Strong<dyn IProgressCallback>) };
    cb.onProgress(bytes as i64, total as i64).is_ok()
}

impl Interface for ImageService {}

impl IImageService for ImageService {
    fn createBackingImage(
        &self,
        name: &str,
        size: i64,
        flags: i32,
        on_progress: Option<&Strong<dyn IProgressCallback>>,
    ) -> BinderResult<()> {
        self.check_uid()?;
        let _svc = self.service_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut mgr = self.manager.lock().unwrap_or_else(|e| e.into_inner());

        if size < 0 {
            return Err(service_err("Cannot use negative size", FIEMAP_ERROR));
        }

        let (cb, ctx): (
            Option<crate::ffi::GsidProgressCallback>,
            *mut c_void,
        ) = match on_progress {
            Some(c) => (
                Some(binder_progress_trampoline),
                (c as *const Strong<dyn IProgressCallback>) as *mut c_void,
            ),
            None => (None, std::ptr::null_mut()),
        };

        mgr.create_image(name, size as u64, flags, cb, ctx)
            .map_err(|(code, msg)| service_err(&msg, code))
    }

    fn deleteBackingImage(&self, name: &str) -> BinderResult<()> {
        self.check_uid()?;
        let _svc = self.service_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut mgr = self.manager.lock().unwrap_or_else(|e| e.into_inner());
        if !mgr.delete_image(name) {
            return Err(service_err(
                &format!("Failed to delete backing image: {name}"),
                FIEMAP_ERROR,
            ));
        }
        Ok(())
    }

    fn mapImageDevice(
        &self,
        name: &str,
        timeout_ms: i32,
        mapping: &mut MappedImage,
    ) -> BinderResult<()> {
        self.check_uid()?;
        let _svc = self.service_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut mgr = self.manager.lock().unwrap_or_else(|e| e.into_inner());
        let timeout = if timeout_ms < 0 { 0 } else { timeout_ms as u64 };
        match mgr.map_image_device(name, timeout) {
            Some(path) => {
                mapping.path = path;
                Ok(())
            }
            None => Err(service_err(
                &format!("Failed to map image device: {name}"),
                FIEMAP_ERROR,
            )),
        }
    }

    fn unmapImageDevice(&self, name: &str) -> BinderResult<()> {
        self.check_uid()?;
        let _svc = self.service_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut mgr = self.manager.lock().unwrap_or_else(|e| e.into_inner());
        if !mgr.unmap_image(name) {
            return Err(service_err(
                &format!("Failed to unmap image device: {name}"),
                FIEMAP_ERROR,
            ));
        }
        Ok(())
    }

    fn backingImageExists(&self, name: &str) -> BinderResult<bool> {
        self.check_uid()?;
        let _svc = self.service_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mgr = self.manager.lock().unwrap_or_else(|e| e.into_inner());
        Ok(mgr.backing_image_exists(name))
    }

    fn isImageMapped(&self, name: &str) -> BinderResult<bool> {
        self.check_uid()?;
        let _svc = self.service_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mgr = self.manager.lock().unwrap_or_else(|e| e.into_inner());
        Ok(mgr.is_image_mapped(name))
    }

    fn getAvbPublicKey(&self, name: &str, dst: &mut AvbPublicKey) -> BinderResult<i32> {
        self.check_uid()?;
        let _svc = self.service_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut mgr = self.manager.lock().unwrap_or_else(|e| e.into_inner());

        let key_result = if let Some(path) = mgr.get_mapped_image_device(name) {
            match OpenOptions::new().read(true).open(&path) {
                Ok(file) => get_avb_public_key_from_fd(file.as_raw_fd()),
                Err(_) => return Ok(IMAGE_ERROR),
            }
        } else {
            let Some(dev) = MappedDeviceHandle::open(&mut mgr, name, MAPPED_DEVICE_TIMEOUT_MS)
            else {
                return Ok(IMAGE_ERROR);
            };
            get_avb_public_key_from_fd(dev.fd())
        };

        match key_result {
            Ok(key) => {
                dst.bytes = key.bytes;
                dst.sha1 = key.sha1.to_vec();
                Ok(IMAGE_OK)
            }
            Err(e) => {
                log::error!("getAvbPublicKey({name}) failed: {e}");
                Ok(IMAGE_ERROR)
            }
        }
    }

    fn getAllBackingImages(&self) -> BinderResult<Vec<String>> {
        self.check_uid()?;
        let _svc = self.service_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mgr = self.manager.lock().unwrap_or_else(|e| e.into_inner());
        Ok(mgr.get_all_backing_images())
    }

    fn zeroFillNewImage(&self, name: &str, bytes: i64) -> BinderResult<()> {
        self.check_uid()?;
        let _svc = self.service_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut mgr = self.manager.lock().unwrap_or_else(|e| e.into_inner());
        if bytes < 0 {
            return Err(service_err("Cannot use negative values", FIEMAP_ERROR));
        }
        mgr.zero_fill_new_image(name, bytes as u64)
            .map_err(|(code, msg)| service_err(&msg, code))
    }

    fn removeAllImages(&self) -> BinderResult<()> {
        self.check_uid()?;
        let _svc = self.service_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut mgr = self.manager.lock().unwrap_or_else(|e| e.into_inner());
        if !mgr.remove_all_images() {
            return Err(service_err("Failed to remove all images", FIEMAP_ERROR));
        }
        Ok(())
    }

    fn disableImage(&self, name: &str) -> BinderResult<()> {
        self.check_uid()?;
        let _svc = self.service_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut mgr = self.manager.lock().unwrap_or_else(|e| e.into_inner());
        if !mgr.disable_image(name) {
            return Err(service_err(
                &format!("Failed to disable image: {name}"),
                FIEMAP_ERROR,
            ));
        }
        Ok(())
    }

    fn removeDisabledImages(&self) -> BinderResult<()> {
        self.check_uid()?;
        let _svc = self.service_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut mgr = self.manager.lock().unwrap_or_else(|e| e.into_inner());
        if !mgr.remove_disabled_images() {
            return Err(service_err(
                "Failed to remove disabled images",
                FIEMAP_ERROR,
            ));
        }
        Ok(())
    }

    fn isImageDisabled(&self, name: &str) -> BinderResult<bool> {
        self.check_uid()?;
        let _svc = self.service_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mgr = self.manager.lock().unwrap_or_else(|e| e.into_inner());
        Ok(mgr.is_image_disabled(name))
    }

    fn getMappedImageDevice(&self, name: &str) -> BinderResult<String> {
        self.check_uid()?;
        let _svc = self.service_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mgr = self.manager.lock().unwrap_or_else(|e| e.into_inner());
        Ok(mgr.get_mapped_image_device(name).unwrap_or_default())
    }
}
