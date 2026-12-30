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

//! Handles that the sensor duplicated into this process.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_GUARD, PAGE_NOACCESS, VirtualQueryEx,
};

use crate::memory::{Memory, Region};

/// Takes over the handle, so it is closed when the scan is done.
fn own(handle: u64) -> io::Result<OwnedHandle> {
    let handle = usize::try_from(handle).unwrap_or_default() as RawHandle;
    if handle.is_null() || handle as isize == -1 {
        return Err(io::Error::other("the handle is invalid"));
    }
    // SAFETY: the sensor duplicated the handle for this scan and left it to us,
    // so nothing else in this process uses or closes it.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Returns the file behind the handle.
pub fn file(handle: u64) -> io::Result<File> {
    own(handle).map(File::from)
}

/// Returns the process behind the handle.
pub fn process(handle: u64) -> io::Result<Process> {
    own(handle).map(Process)
}

/// Process whose memory is scanned.
pub struct Process(OwnedHandle);

impl Process {
    fn handle(&self) -> HANDLE {
        HANDLE(self.0.as_raw_handle())
    }
}

impl Memory for Process {
    fn region(&self, mut address: usize) -> Option<Region> {
        loop {
            let mut info = MEMORY_BASIC_INFORMATION::default();
            // SAFETY: the handle is open and the buffer has the size we pass.
            let n = unsafe {
                VirtualQueryEx(
                    self.handle(),
                    Some(address as *const c_void),
                    &mut info,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            // fails behind the last region
            if n == 0 {
                return None;
            }
            let base = info.BaseAddress as usize;
            if info.State == MEM_COMMIT && (info.Protect & (PAGE_NOACCESS | PAGE_GUARD)).0 == 0 {
                return Some(Region {
                    base,
                    size: info.RegionSize,
                });
            }
            let end = base.checked_add(info.RegionSize)?;
            if end <= address {
                return None;
            }
            address = end;
        }
    }

    fn read(&self, address: usize, buf: &mut [u8]) -> usize {
        let mut read = 0;
        // SAFETY: the handle is open and the buffer has the size we pass. The
        // address belongs to the other process, so a wrong one only fails.
        let result = unsafe {
            ReadProcessMemory(
                self.handle(),
                address as *const c_void,
                buf.as_mut_ptr().cast(),
                buf.len(),
                Some(&mut read),
            )
        };
        // the process can free memory in the meantime, and what was read
        // until then is still good
        if result.is_err() {
            return read.min(buf.len());
        }
        read
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::{AsHandle, IntoRawHandle};
    use windows::Win32::System::Threading::GetCurrentProcess;

    fn current_process() -> Process {
        // SAFETY: the pseudo handle is always valid.
        let pseudo =
            unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(GetCurrentProcess().0) };
        let handle = pseudo.as_handle().try_clone_to_owned().unwrap();
        process(handle.into_raw_handle() as u64).unwrap()
    }

    #[test]
    fn rejects_invalid_handles() {
        for handle in [0, u64::MAX] {
            assert!(file(handle).is_err());
            assert!(process(handle).is_err());
        }
    }

    #[test]
    fn reads_the_memory_of_a_process() {
        let process = current_process();
        let needle: Vec<u8> = (0..64u8).map(|b| b ^ 0x5a).collect();
        let address = needle.as_ptr() as usize;

        let region = process.region(address).unwrap();
        assert!(region.base <= address && address + needle.len() <= region.base + region.size);

        let mut buf = [0u8; 64];
        assert_eq!(process.read(address, &mut buf), 64);
        assert_eq!(buf.as_slice(), needle);

        // the first page of a process is never mapped
        assert_eq!(process.read(0, &mut buf), 0);
    }

    #[test]
    fn regions_move_on_and_end() {
        let process = current_process();
        let (mut address, mut count) = (0, 0);
        while let Some(region) = process.region(address) {
            assert!(region.base >= address);
            address = region.base + region.size;
            count += 1;
        }
        assert!(count > 10);
    }
}
