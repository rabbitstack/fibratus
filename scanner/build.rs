// Copyright 2026 by Nedim Sabic Sabic
// https://www.fibratus.io
// All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//  http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Embeds the version resource in the executable. The version comes from
//! the `VERSION` variable the Fibratus release build sets, so both binaries
//! in the MSI carry the same one. Local builds fall back to the crate version.

use std::env;

use winresource::{VersionInfo, WindowsResource};

fn main() {
    println!("cargo:rerun-if-env-changed=VERSION");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let version = env::var("VERSION")
        .ok()
        .map(|v| v.trim_matches('"').trim_start_matches('v').to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
    let packed = pack(&version);

    let mut res = WindowsResource::new();
    res.set("CompanyName", "Fibratus")
        .set("FileDescription", "Fibratus YARA scanner")
        .set("ProductName", "Fibratus")
        .set("InternalName", "fibratus-scanner")
        .set("OriginalFilename", "fibratus-scanner.exe")
        .set("LegalCopyright", "Copyright (C) 2026")
        .set("FileVersion", &version)
        .set("ProductVersion", &version)
        .set_version_info(VersionInfo::FILEVERSION, packed)
        .set_version_info(VersionInfo::PRODUCTVERSION, packed);
    if let Err(e) = res.compile() {
        panic!("failed to compile the version resource: {e}");
    }
}

/// Packs `major.minor.patch[.build]` into the binary `VERSIONINFO` form.
/// Pre-release suffixes such as `-rc1` don't fit and are ignored.
fn pack(version: &str) -> u64 {
    let core = version.split(['-', '+']).next().unwrap_or_default();
    core.split('.')
        .take(4)
        .map(|p| p.parse::<u16>().unwrap_or(0))
        .chain(std::iter::repeat(0))
        .take(4)
        .fold(0u64, |acc, p| (acc << 16) | u64::from(p))
}
