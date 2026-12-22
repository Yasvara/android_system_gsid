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

//! Pure Rust `gsid` daemon entry point.

mod avb;
mod ffi;
mod image_service;
mod installer;
mod paths;
mod service;
mod state;

use std::env;
use std::process::ExitCode;

use gsi_aidl_interface::aidl::android::gsi::IGsiService::IGsiService;

use crate::service::{GsiService, GSI_SERVICE_NAME};

fn dump_device_mapper() -> ExitCode {
    let svc: std::result::Result<binder::Strong<dyn IGsiService>, binder::StatusCode> =
        binder::get_interface(GSI_SERVICE_NAME);
    match svc {
        Ok(s) => match s.dumpDeviceMapperDevices() {
            Ok(out) => {
                print!("{out}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Could not dump device-mapper devices: {e}");
                ExitCode::FAILURE
            }
        },
        Err(_) => {
            eprintln!("Could not start IGsiService.");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    logger::init(
        logger::Config::default()
            .with_tag_on_device("gsid")
            .with_max_level(log::LevelFilter::Info),
    );

    // Create globally readable files.
    unsafe { libc::umask(0o022) };

    let args: Vec<String> = env::args().collect();
    if let Some(arg1) = args.get(1).map(String::as_str) {
        match arg1 {
            "run-startup-tasks" => {
                GsiService::run_startup_tasks();
                return ExitCode::SUCCESS;
            }
            "dump-device-mapper" => {
                return dump_device_mapper();
            }
            "verify-image-maps" => {
                GsiService::verify_image_maps();
                return ExitCode::SUCCESS;
            }
            _ => {}
        }
    }

    GsiService::register(GSI_SERVICE_NAME);
    binder::ProcessState::start_thread_pool();
    binder::ProcessState::join_thread_pool();

    ExitCode::SUCCESS
}
