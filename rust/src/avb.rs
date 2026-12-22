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

//! Safe AVB footer/vbmeta public-key extraction from a block device or image fd.
//!
//! Bug fix #3: uses `checked_sub` for `AVB_FOOTER_SIZE` and strictly caps
//! `vbmeta_size` before allocating to prevent OOM/DoS on malformed images.

use std::fmt;
use std::io;
use std::os::unix::io::RawFd;
use std::slice;

use crate::ffi;

pub const AVB_FOOTER_SIZE: u64 = 64;
pub const MAX_VBMETA_SIZE: u64 = 64 * 1024 * 1024;
pub const SHA1_DIGEST_LENGTH: usize = 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvbPublicKeyData {
    pub bytes: Vec<u8>,
    pub sha1: [u8; SHA1_DIGEST_LENGTH],
}

#[derive(Debug)]
pub enum AvbError {
    DeviceSizeUnavailable,
    ImageTooSmall(u64),
    Io(io::Error),
    InvalidFooter,
    InvalidVbmetaRange {
        offset: u64,
        size: u64,
        footer_offset: u64,
    },
    VbmetaTooLarge(u64),
    VerifyFailed(i32),
}

impl fmt::Display for AvbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AvbError::DeviceSizeUnavailable => write!(f, "failed to get block device size"),
            AvbError::ImageTooSmall(sz) => {
                write!(f, "image size {sz} is smaller than AVB footer ({AVB_FOOTER_SIZE})")
            }
            AvbError::Io(e) => write!(f, "I/O error: {e}"),
            AvbError::InvalidFooter => write!(f, "invalid AVB footer"),
            AvbError::InvalidVbmetaRange {
                offset,
                size,
                footer_offset,
            } => write!(
                f,
                "invalid VBMeta range: offset={offset} size={size} footer_offset={footer_offset}"
            ),
            AvbError::VbmetaTooLarge(sz) => {
                write!(f, "VBMeta size {sz} exceeds cap {MAX_VBMETA_SIZE}")
            }
            AvbError::VerifyFailed(code) => {
                write!(f, "avb_vbmeta_image_verify failed with code {code}")
            }
        }
    }
}

impl std::error::Error for AvbError {}

pub fn get_avb_public_key_from_fd(fd: RawFd) -> Result<AvbPublicKeyData, AvbError> {
    let total_size = ffi::get_block_device_size(fd).ok_or(AvbError::DeviceSizeUnavailable)?;

    let footer_offset = total_size
        .checked_sub(AVB_FOOTER_SIZE)
        .ok_or(AvbError::ImageTooSmall(total_size))?;

    let mut footer_bytes = [0u8; AVB_FOOTER_SIZE as usize];
    ffi::read_fully_at_offset(fd, &mut footer_bytes, footer_offset).map_err(AvbError::Io)?;

    let mut vbmeta_offset: u64 = 0;
    let mut vbmeta_size: u64 = 0;
    let footer_ok = unsafe {
        ffi::gsid_avb_footer_parse(
            footer_bytes.as_ptr(),
            footer_bytes.len(),
            &mut vbmeta_offset,
            &mut vbmeta_size,
        )
    };
    if !footer_ok {
        return Err(AvbError::InvalidFooter);
    }

    if vbmeta_size == 0 {
        return Err(AvbError::InvalidVbmetaRange {
            offset: vbmeta_offset,
            size: vbmeta_size,
            footer_offset,
        });
    }
    if vbmeta_size > MAX_VBMETA_SIZE {
        return Err(AvbError::VbmetaTooLarge(vbmeta_size));
    }
    let vbmeta_end = vbmeta_offset
        .checked_add(vbmeta_size)
        .ok_or(AvbError::InvalidVbmetaRange {
            offset: vbmeta_offset,
            size: vbmeta_size,
            footer_offset,
        })?;
    if vbmeta_end > footer_offset {
        return Err(AvbError::InvalidVbmetaRange {
            offset: vbmeta_offset,
            size: vbmeta_size,
            footer_offset,
        });
    }

    let mut vbmeta_bytes = vec![0u8; vbmeta_size as usize];
    ffi::read_fully_at_offset(fd, &mut vbmeta_bytes, vbmeta_offset).map_err(AvbError::Io)?;

    let mut key_ptr: *const u8 = std::ptr::null();
    let mut key_len: usize = 0;
    let mut sha1 = [0u8; SHA1_DIGEST_LENGTH];

    let rc = unsafe {
        ffi::gsid_avb_vbmeta_verify_and_extract_key(
            vbmeta_bytes.as_ptr(),
            vbmeta_bytes.len(),
            &mut key_ptr,
            &mut key_len,
            sha1.as_mut_ptr(),
            sha1.len(),
        )
    };
    if rc != 0 {
        return Err(AvbError::VerifyFailed(rc));
    }

    let bytes = if !key_ptr.is_null() && key_len > 0 {
        unsafe { slice::from_raw_parts(key_ptr, key_len) }.to_vec()
    } else {
        Vec::new()
    };

    Ok(AvbPublicKeyData { bytes, sha1 })
}
