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

//! Pure Rust `IGsiService` binder service implementation.

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use binder::{
    register_lazy_service, BinderFeatures, ExceptionCode, Interface, ParcelFileDescriptor,
    Result as BinderResult, Status, Strong, ThreadState,
};
use gsi_aidl_interface::aidl::android::gsi::{
    AvbPublicKey::AvbPublicKey,
    GsiProgress::GsiProgress,
    IGsiService::{BnGsiService, IGsiService, INSTALL_ERROR_GENERIC, INSTALL_OK},
    IGsiServiceCallback::IGsiServiceCallback,
    IImageService::{BnImageService, IImageService},
};

use crate::avb::get_avb_public_key_from_fd;
use crate::ffi::{self, ImageManagerHandle};
use crate::image_service::ImageService;
use crate::installer::{PartitionInstaller, ProgressTracker};
use crate::paths::{
    complete_indication_file, default_dsu_metadata_key_dir, dsu_install_dir_file,
    dsu_metadata_key_dir_file, get_backing_file, get_dsu_slot, is_valid_slot_name,
    open_dir_nofollow_canonical, DEFAULT_DSU_IMAGE_FOLDER, DSU_ACTIVE_FILE,
    DSU_INSTALL_STATUS_FILE, DSU_METADATA_PREFIX, DSU_SD_PREFIX, IMAGE_DATA_PREFIX,
    IMAGE_METADATA_PREFIX,
};
use crate::state::{
    disable_gsi, get_active_dsu, get_install_status, get_installed_dsu_slots,
    get_installed_image_dir, is_gsi_installed, is_gsi_running, is_installation_complete,
    remove_gsi_files, reset_boot_attempt_counter, set_boot_mode, uninstall_gsi,
    ANDROID_RB_PROPERTY, INSTALL_STATUS_DISABLED, INSTALL_STATUS_OK, INSTALL_STATUS_WIPE,
};

pub const GSI_SERVICE_NAME: &str = "gsiservice";

const LP_SECTOR_SIZE: i64 = 512;
const MIN_SCRATCH_SIZE: u64 = 512 * 1024 * 1024;
const MAX_SCRATCH_SIZE: u64 = 2 * 1024 * 1024 * 1024;
const MSDOS_SUPER_MAGIC: i64 = 0x4d44;
const FIEMAP_ERROR: i32 = 1;

const AID_ROOT: u32 = 0;
const AID_SYSTEM: u32 = 1000;
const AID_SHELL: u32 = 2000;

#[derive(Default)]
struct ServiceState {
    install_dir: String,
    installer: Option<PartitionInstaller>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AccessLevel {
    System,
    SystemOrShell,
}

fn check_uid(level: AccessLevel) -> BinderResult<()> {
    let uid = ThreadState::get_calling_uid();
    let allowed = match level {
        AccessLevel::System => uid == AID_ROOT || uid == AID_SYSTEM,
        AccessLevel::SystemOrShell => uid == AID_ROOT || uid == AID_SYSTEM || uid == AID_SHELL,
    };
    if allowed {
        Ok(())
    } else {
        Err(Status::new_exception_str(
            ExceptionCode::SECURITY,
            Some(&format!("UID {uid} is not allowed")),
        ))
    }
}

fn binder_service_error(message: &str, code: i32) -> Status {
    Status::new_service_specific_error_str(code, Some(message))
}

fn is_external_storage_path(path: &str) -> bool {
    if !path.starts_with(DSU_SD_PREFIX) {
        return false;
    }
    let Ok(c_path) = CString::new(path) else {
        return false;
    };
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return false;
    }
    let mut info: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatfs(fd, &mut info) };
    unsafe { libc::close(fd) };
    if rc != 0 {
        return false;
    }
    info.f_type as i64 == MSDOS_SUPER_MAGIC
}

fn save_installation(installation: &str) -> i32 {
    let dsu_slot = get_dsu_slot(installation);
    let install_dir_file = dsu_install_dir_file(&dsu_slot);
    if let Some(parent) = Path::new(&install_dir_file).parent() {
        if !parent.exists() {
            if let Err(e) = fs::create_dir_all(parent) {
                log::error!("Failed to mkdir {}: {e}", parent.display());
                return INSTALL_ERROR_GENERIC;
            }
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_SYNC | libc::O_CLOEXEC)
        .open(&install_dir_file);
    match file {
        Ok(mut f) => match f.write_all(installation.as_bytes()) {
            Ok(()) => INSTALL_OK,
            Err(e) => {
                log::error!("Write failed for {install_dir_file}: {e}");
                INSTALL_ERROR_GENERIC
            }
        },
        Err(e) => {
            log::error!("Open failed for {install_dir_file}: {e}");
            INSTALL_ERROR_GENERIC
        }
    }
}

fn validate_install_params(install_dir: &mut String) -> i32 {
    if install_dir.is_empty()
        || install_dir == "/data/gsi"
        || install_dir == DEFAULT_DSU_IMAGE_FOLDER
    {
        *install_dir = format!("{DEFAULT_DSU_IMAGE_FOLDER}dsu");
    }
    if !Path::new(install_dir.as_str()).exists()
        && (install_dir.starts_with(DSU_SD_PREFIX)
            || install_dir.starts_with(DEFAULT_DSU_IMAGE_FOLDER))
    {
        if let Err(e) = fs::create_dir_all(install_dir.as_str()) {
            log::error!("Failed to create {install_dir}: {e}");
            return INSTALL_ERROR_GENERIC;
        }
    }
    let allowed = [DEFAULT_DSU_IMAGE_FOLDER, DSU_SD_PREFIX];
    let mut normalized = match open_dir_nofollow_canonical(install_dir, &allowed) {
        Ok(p) => p,
        Err(_) => return INSTALL_ERROR_GENERIC,
    };
    if !normalized.ends_with('/') {
        normalized.push('/');
    }
    if is_external_storage_path(&normalized) {
        if !ffi::check_external_storage_verity_allowed() {
            log::error!("cannot install GSIs to external media if verity uses check_at_most_once");
            return INSTALL_ERROR_GENERIC;
        }
    } else if let Some(rest) = normalized.strip_prefix(DEFAULT_DSU_IMAGE_FOLDER) {
        if !is_valid_slot_name(rest.trim_end_matches('/')) {
            log::error!("cannot install DSU to invalid slot path: {normalized}");
            return INSTALL_ERROR_GENERIC;
        }
    } else {
        log::error!("cannot install DSU to {normalized}");
        return INSTALL_ERROR_GENERIC;
    }
    let dsu_slot = get_dsu_slot(&normalized);
    if !is_valid_slot_name(&dsu_slot) {
        log::error!("Invalid DSU slot name: {dsu_slot}");
        return INSTALL_ERROR_GENERIC;
    }
    *install_dir = normalized;
    INSTALL_OK
}

fn active_dsu_slot_from_state(state: &ServiceState) -> String {
    if !state.install_dir.is_empty() {
        get_dsu_slot(&state.install_dir)
    } else {
        get_active_dsu().unwrap_or_default()
    }
}

fn active_installed_image_dir_from_state(state: &ServiceState) -> String {
    if let Some(installer) = &state.installer {
        installer.install_dir().to_string()
    } else {
        get_installed_image_dir()
    }
}

pub struct GsiService {
    state: Arc<Mutex<ServiceState>>,
    image_service_lock: Arc<Mutex<()>>,
    tracker: Arc<ProgressTracker>,
}

impl GsiService {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(ServiceState::default())),
            image_service_lock: Arc::new(Mutex::new(())),
            tracker: Arc::new(ProgressTracker::new()),
        }
    }

    pub fn register(name: &str) {
        let service = BnGsiService::new_binder(Self::new(), BinderFeatures::default());
        if let Err(err) = register_lazy_service(name, service.as_binder()) {
            panic!("Could not register gsi service '{name}': {err:?}");
        }
    }

    fn enforce_system_or_shell_if_unlock(&self) -> BinderResult<()> {
        let active_slot = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            active_dsu_slot_from_state(&state)
        };
        if active_slot.ends_with(".lock") {
            check_uid(AccessLevel::System)
        } else {
            check_uid(AccessLevel::SystemOrShell)
        }
    }

    fn enable_gsi_locked(state: &ServiceState, one_shot: bool, dsu_slot: &str) -> i32 {
        if !is_valid_slot_name(dsu_slot) {
            log::error!("Invalid DSU slot name: {dsu_slot}");
            return INSTALL_ERROR_GENERIC;
        }
        if !get_installed_dsu_slots().iter().any(|s| s == dsu_slot) {
            log::error!("DSU slot {dsu_slot} is not installed");
            return INSTALL_ERROR_GENERIC;
        }
        if !is_gsi_installed() || state.installer.is_some() {
            return INSTALL_ERROR_GENERIC;
        }
        if !disable_gsi() || !set_boot_mode(one_shot) || !reset_boot_attempt_counter() {
            return INSTALL_ERROR_GENERIC;
        }
        if let Err(e) = fs::write(DSU_ACTIVE_FILE, dsu_slot) {
            log::error!("cannot write active DSU slot ({dsu_slot}): {e}");
            return INSTALL_ERROR_GENERIC;
        }
        ffi::restorecon_metadata_files(DSU_METADATA_PREFIX);
        INSTALL_OK
    }

    pub fn run_startup_tasks() {
        for slot in get_installed_dsu_slots() {
            if !is_installation_complete(&slot) {
                log::info!("CleanCorruptedInstallation for slot: {slot}");
                let ok = fs::read_to_string(dsu_install_dir_file(&slot))
                    .map(|dir| remove_gsi_files(&dir))
                    .unwrap_or(false);
                if !ok {
                    log::error!("Failed to CleanCorruptedInstallation on {slot}");
                }
            }
        }
        if get_active_dsu().is_none() {
            log::info!("no DSU");
            return;
        }
        let Some(boot_key) = get_install_status() else {
            log::error!("read {DSU_INSTALL_STATUS_FILE} failed");
            return;
        };
        if !is_gsi_running() {
            if boot_key == INSTALL_STATUS_WIPE {
                remove_gsi_files(&get_installed_image_dir());
            }
        } else if boot_key.trim().parse::<i32>().is_ok() {
            let _ = fs::write(DSU_INSTALL_STATUS_FILE, INSTALL_STATUS_OK);
        }
    }

    pub fn verify_image_maps() {
        for (metadata_dir, data_dir) in [
            ("/metadata/gsi/remount", "/data/gsi/remount"),
            ("/metadata/gsi/ota", "/data/gsi/ota"),
        ] {
            if let Some(mgr) = ImageManagerHandle::open(metadata_dir, data_dir) {
                if mgr.validate() {
                    log::info!("ImageManager verification passed for {metadata_dir}");
                } else {
                    log::error!("ImageManager for {metadata_dir} failed validation. Rebooting.");
                    ffi::set_property(ANDROID_RB_PROPERTY, "reboot,fastboot");
                }
            } else {
                log::error!("Could not open ImageManager for {metadata_dir}");
            }
        }
    }
}

impl Interface for GsiService {}

impl IGsiService for GsiService {
    fn commitGsiChunkFromStream(
        &self,
        stream: &ParcelFileDescriptor,
        bytes: i64,
    ) -> BinderResult<bool> {
        self.enforce_system_or_shell_if_unlock()?;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(installer) = state.installer.as_mut() else {
            return Ok(false);
        };
        Ok(installer.commit_gsi_chunk_from_stream(stream.as_raw_fd(), bytes))
    }

    fn getInstallProgress(&self) -> BinderResult<GsiProgress> {
        check_uid(AccessLevel::SystemOrShell)?;
        Ok(self.tracker.snapshot())
    }

    fn setGsiAshmem(&self, stream: &ParcelFileDescriptor, size: i64) -> BinderResult<bool> {
        self.enforce_system_or_shell_if_unlock()?;
        if size <= 0 {
            return Ok(false);
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(installer) = state.installer.as_mut() else {
            return Ok(false);
        };
        Ok(installer.map_ashmem(stream.as_raw_fd(), size as usize))
    }

    fn commitGsiChunkFromAshmem(&self, bytes: i64) -> BinderResult<bool> {
        self.enforce_system_or_shell_if_unlock()?;
        if bytes < 0 {
            return Ok(false);
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(installer) = state.installer.as_mut() else {
            return Ok(false);
        };
        Ok(installer.commit_gsi_chunk_from_ashmem(bytes as usize))
    }

    fn enableGsi(&self, one_shot: bool, dsu_slot: &str) -> BinderResult<i32> {
        self.enforce_system_or_shell_if_unlock()?;
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Ok(Self::enable_gsi_locked(&state, one_shot, dsu_slot))
    }

    fn enableGsiAsync(
        &self,
        one_shot: bool,
        dsu_slot: &str,
        result: &Strong<dyn IGsiServiceCallback>,
    ) -> BinderResult<()> {
        self.enforce_system_or_shell_if_unlock()?;
        let status = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            Self::enable_gsi_locked(&state, one_shot, dsu_slot)
        };
        let _ = result.onResult(status);
        Ok(())
    }

    fn isGsiEnabled(&self) -> BinderResult<bool> {
        check_uid(AccessLevel::SystemOrShell)?;
        let _state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(status) = get_install_status() else {
            return Ok(false);
        };
        Ok(status != INSTALL_STATUS_DISABLED && status != INSTALL_STATUS_WIPE)
    }

    fn cancelGsiInstall(&self) -> BinderResult<bool> {
        self.enforce_system_or_shell_if_unlock()?;
        self.tracker.should_abort.store(true, Ordering::Release);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let dir = active_installed_image_dir_from_state(&state);
        state.installer = None;
        state.install_dir.clear();
        self.tracker.should_abort.store(false, Ordering::Release);
        Ok(remove_gsi_files(&dir))
    }

    fn isGsiInstallInProgress(&self) -> BinderResult<bool> {
        check_uid(AccessLevel::SystemOrShell)?;
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Ok(state.installer.is_some() || !state.install_dir.is_empty())
    }

    fn removeGsi(&self) -> BinderResult<bool> {
        self.enforce_system_or_shell_if_unlock()?;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.installer.is_some() {
            return Ok(false);
        }
        if is_gsi_running() {
            Ok(uninstall_gsi())
        } else {
            let dir = active_installed_image_dir_from_state(&state);
            state.install_dir.clear();
            Ok(remove_gsi_files(&dir))
        }
    }

    fn removeGsiAsync(&self, result: &Strong<dyn IGsiServiceCallback>) -> BinderResult<()> {
        self.enforce_system_or_shell_if_unlock()?;
        let ok = self.removeGsi()?;
        let _ = result.onResult(if ok { INSTALL_OK } else { INSTALL_ERROR_GENERIC });
        Ok(())
    }

    fn disableGsi(&self) -> BinderResult<bool> {
        self.enforce_system_or_shell_if_unlock()?;
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.installer.is_some() || !is_gsi_installed() {
            return Ok(false);
        }
        Ok(disable_gsi())
    }

    fn isGsiInstalled(&self) -> BinderResult<bool> {
        check_uid(AccessLevel::SystemOrShell)?;
        let _state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Ok(is_gsi_installed())
    }

    fn isGsiRunning(&self) -> BinderResult<bool> {
        check_uid(AccessLevel::SystemOrShell)?;
        let _state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Ok(is_gsi_running())
    }

    fn getActiveDsuSlot(&self) -> BinderResult<String> {
        check_uid(AccessLevel::SystemOrShell)?;
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Ok(active_dsu_slot_from_state(&state))
    }

    fn getInstalledGsiImageDir(&self) -> BinderResult<String> {
        check_uid(AccessLevel::SystemOrShell)?;
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !is_gsi_installed() {
            return Ok(String::new());
        }
        Ok(active_installed_image_dir_from_state(&state))
    }

    fn getInstalledDsuSlots(&self) -> BinderResult<Vec<String>> {
        check_uid(AccessLevel::SystemOrShell)?;
        let _state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Ok(get_installed_dsu_slots())
    }

    fn openInstall(&self, install_dir: &str) -> BinderResult<i32> {
        check_uid(AccessLevel::SystemOrShell)?;
        let mut dir = install_dir.to_string();
        let status = validate_install_params(&mut dir);
        if status != INSTALL_OK {
            return Ok(status);
        }
        if get_dsu_slot(&dir).ends_with(".lock") {
            check_uid(AccessLevel::System)?;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.installer.is_some() || !state.install_dir.is_empty() {
            return Ok(INSTALL_ERROR_GENERIC);
        }
        let status = save_installation(&dir);
        if status != INSTALL_OK {
            return Ok(status);
        }
        let dsu_slot = get_dsu_slot(&dir);
        let key_dir = default_dsu_metadata_key_dir(&dsu_slot);
        let _ = fs::write(dsu_metadata_key_dir_file(&dsu_slot), &key_dir);
        state.install_dir = dir;
        Ok(INSTALL_OK)
    }

    fn closeInstall(&self) -> BinderResult<i32> {
        self.enforce_system_or_shell_if_unlock()?;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.installer.is_some() || state.install_dir.is_empty() {
            return Ok(INSTALL_ERROR_GENERIC);
        }
        let dsu_slot = get_dsu_slot(&state.install_dir);
        if fs::write(complete_indication_file(&dsu_slot), "OK").is_err() {
            return Ok(INSTALL_ERROR_GENERIC);
        }
        if !is_gsi_installed() && !disable_gsi() {
            return Ok(INSTALL_ERROR_GENERIC);
        }
        state.install_dir.clear();
        ffi::restorecon_metadata_files(DSU_METADATA_PREFIX);
        Ok(INSTALL_OK)
    }

    fn createPartition(&self, name: &str, size: i64, read_only: bool) -> BinderResult<i32> {
        self.enforce_system_or_shell_if_unlock()?;
        if name.is_empty() || size < 0 || (size % LP_SECTOR_SIZE) != 0 {
            return Ok(INSTALL_ERROR_GENERIC);
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.install_dir.is_empty() {
            return Ok(INSTALL_ERROR_GENERIC);
        }
        if let Some(mut prev) = state.installer.take() {
            let prev_status = prev.finish_install();
            if prev_status != INSTALL_OK {
                return Ok(prev_status);
            }
        }
        let dsu_slot = get_dsu_slot(&state.install_dir);
        let mut installer = PartitionInstaller::new(
            Arc::clone(&self.tracker),
            state.install_dir.clone(),
            name.to_string(),
            dsu_slot,
            size,
            read_only,
        );
        let status = installer.start_install();
        if status != INSTALL_OK {
            return Ok(status);
        }
        state.installer = Some(installer);
        Ok(INSTALL_OK)
    }

    fn closePartition(&self) -> BinderResult<i32> {
        self.enforce_system_or_shell_if_unlock()?;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mut installer) = state.installer.take() else {
            return Ok(INSTALL_ERROR_GENERIC);
        };
        Ok(installer.finish_install())
    }

    fn zeroPartition(&self, name: &str) -> BinderResult<i32> {
        self.enforce_system_or_shell_if_unlock()?;
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if is_gsi_running() || state.installer.is_some() {
            return Ok(INSTALL_ERROR_GENERIC);
        }
        let active_dsu = active_dsu_slot_from_state(&state);
        if active_dsu.is_empty() {
            return Ok(INSTALL_ERROR_GENERIC);
        }
        let install_dir = active_installed_image_dir_from_state(&state);
        let backing = get_backing_file(name);
        Ok(PartitionInstaller::wipe_writable(
            &active_dsu,
            &install_dir,
            &backing,
        ))
    }

    fn openImageService(&self, prefix: &str) -> BinderResult<Strong<dyn IImageService>> {
        let uid = ThreadState::get_calling_uid();
        if uid != AID_ROOT && uid != AID_SYSTEM {
            return Err(Status::new_exception_str(
                ExceptionCode::SECURITY,
                Some(&format!("UID {uid} is not allowed")),
            ));
        }
        if prefix.is_empty() || prefix.contains("..") || prefix.contains('/') || prefix.contains('\0')
        {
            return Err(binder_service_error("Invalid prefix", FIEMAP_ERROR));
        }
        let metadata_dir = format!("{IMAGE_METADATA_PREFIX}{prefix}");
        let data_dir = format!("{IMAGE_DATA_PREFIX}{prefix}");
        let _ = fs::create_dir_all(&metadata_dir);
        let _ = fs::create_dir_all(&data_dir);

        let canonical_meta =
            open_dir_nofollow_canonical(&metadata_dir, &[IMAGE_METADATA_PREFIX])
                .map_err(|e| binder_service_error(&e, FIEMAP_ERROR))?;
        let canonical_data = open_dir_nofollow_canonical(&data_dir, &[IMAGE_DATA_PREFIX])
            .map_err(|e| binder_service_error(&e, FIEMAP_ERROR))?;

        let Some(mgr) = ImageManagerHandle::open(&canonical_meta, &canonical_data) else {
            return Err(binder_service_error(
                "Could not open ImageManager",
                FIEMAP_ERROR,
            ));
        };
        let svc = ImageService::new(uid, Arc::clone(&self.image_service_lock), mgr);
        Ok(BnImageService::new_binder(svc, BinderFeatures::default()))
    }

    fn dumpDeviceMapperDevices(&self) -> BinderResult<String> {
        check_uid(AccessLevel::SystemOrShell)?;
        ffi::dump_device_mapper_devices()
            .ok_or_else(|| binder_service_error("Could not dump device-mapper devices", 1))
    }

    fn getAvbPublicKey(&self, dst: &mut AvbPublicKey) -> BinderResult<i32> {
        self.enforce_system_or_shell_if_unlock()?;
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(installer) = state.installer.as_ref() else {
            return Ok(INSTALL_ERROR_GENERIC);
        };
        let fd = installer.get_partition_fd();
        if fd < 0 {
            return Ok(INSTALL_ERROR_GENERIC);
        }
        match get_avb_public_key_from_fd(fd) {
            Ok(key) => {
                dst.bytes = key.bytes;
                dst.sha1 = key.sha1.to_vec();
                Ok(INSTALL_OK)
            }
            Err(e) => {
                log::error!("getAvbPublicKey failed: {e}");
                Ok(INSTALL_ERROR_GENERIC)
            }
        }
    }

    fn suggestScratchSize(&self) -> BinderResult<i64> {
        check_uid(AccessLevel::SystemOrShell)?;
        let Ok(c_data) = CString::new("/data") else {
            return Ok(MIN_SCRATCH_SIZE as i64);
        };
        let mut sb: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c_data.as_ptr(), &mut sb) } != 0 {
            return Ok(MIN_SCRATCH_SIZE as i64);
        }
        let free = (sb.f_bavail as u64).saturating_mul(sb.f_frsize as u64);
        let suggested = (free / 2).clamp(MIN_SCRATCH_SIZE, MAX_SCRATCH_SIZE);
        Ok(suggested as i64)
    }
}
