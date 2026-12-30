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

//! Runs the real program and talks to it like the sensor does.

use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::io::{AsRawHandle, RawHandle};
use std::process::{Child, ChildStdout, Command, Stdio};

use prost::Message;
use scanner::PROTOCOL_VERSION;
use scanner::messages::{
    FileTarget, HelloRequest, LoadRulesRequest, PingRequest, ProcessTarget, Request, Response,
    RuleSource, ScanRequest, ScanResponse, ScanStatus, request, response, scan_request::Target,
};
use windows::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessHandleCount, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_READ,
};

const RULES: &str = r#"
    import "pe"
    rule needle { strings: $a = "c2NhbiBtZSBwbGVhc2U" condition: $a }
    rule program { condition: pe.number_of_sections > 0 }
"#;

struct Scanner {
    child: Child,
    output: ChildStdout,
    id: u64,
}

impl Scanner {
    fn start() -> Scanner {
        let mut child = Command::new(env!("CARGO_BIN_EXE_fibratus-scanner"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = child.stdout.take().unwrap();
        Scanner {
            child,
            output,
            id: 0,
        }
    }

    /// Starts a scanner that has loaded the rules.
    fn with_rules() -> Scanner {
        let mut scanner = Scanner::start();
        let hello = scanner.call(request::Kind::Hello(HelloRequest {
            protocol_version: PROTOCOL_VERSION,
            max_file_size: 100 << 20,
            max_response_size: 256 << 10,
            fast_scan: true,
        }));
        let response::Kind::Hello(hello) = hello else {
            panic!("{hello:?}")
        };
        assert_eq!(hello.protocol_version, PROTOCOL_VERSION);
        assert!(!hello.engine_version.is_empty());

        let loaded = scanner.call(request::Kind::LoadRules(LoadRulesRequest {
            generation: 5,
            sources: vec![RuleSource {
                id: "test.yar".into(),
                namespace: String::new(),
                content: RULES.into(),
            }],
        }));
        let response::Kind::LoadRules(loaded) = loaded else {
            panic!("{loaded:?}")
        };
        assert_eq!((loaded.generation, loaded.rules), (5, 2), "{loaded:?}");
        scanner
    }

    fn call(&mut self, kind: request::Kind) -> response::Kind {
        self.id += 1;
        let body = Request {
            id: self.id,
            kind: Some(kind),
        }
        .encode_to_vec();
        let input = self.child.stdin.as_mut().unwrap();
        input.write_all(&(body.len() as u32).to_le_bytes()).unwrap();
        input.write_all(&body).unwrap();

        let mut size = [0u8; 4];
        self.output.read_exact(&mut size).unwrap();
        let mut body = vec![0u8; u32::from_le_bytes(size) as usize];
        self.output.read_exact(&mut body).unwrap();
        let response = Response::decode(body.as_slice()).unwrap();
        assert_eq!(response.id, self.id);
        response.kind.unwrap()
    }

    fn scan(&mut self, target: Target) -> ScanResponse {
        let response = self.call(request::Kind::Scan(ScanRequest {
            timeout_ms: 60_000,
            target: Some(target),
        }));
        let response::Kind::Scan(response) = response else {
            panic!("{response:?}")
        };
        response
    }

    /// Duplicates the handle into the scanner.
    fn give(&self, handle: RawHandle) -> u64 {
        let mut duplicate = HANDLE::default();
        // SAFETY: all handles are open for the duration of the call.
        unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                HANDLE(handle),
                HANDLE(self.child.as_raw_handle()),
                &mut duplicate,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
        }
        .unwrap();
        duplicate.0 as u64
    }

    fn handle_count(&self) -> u32 {
        let mut count = 0;
        // SAFETY: the handle of the child is open.
        unsafe { GetProcessHandleCount(HANDLE(self.child.as_raw_handle()), &mut count) }.unwrap();
        count
    }
}

impl Drop for Scanner {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn names(response: &ScanResponse) -> Vec<&str> {
    assert_eq!(
        response.status(),
        ScanStatus::Completed,
        "{}",
        response.error
    );
    response.matches.iter().map(|m| m.rule.as_str()).collect()
}

#[test]
fn scans_buffers_and_files_and_closes_the_handles() {
    let mut scanner = Scanner::with_rules();
    let found = scanner.scan(Target::Data(b"..c2NhbiBtZSBwbGVhc2U..".to_vec()));
    assert_eq!(names(&found), ["needle"]);

    let path = r"C:\Windows\System32\cmd.exe";
    let mut handles = 0;
    for i in 0..4 {
        let file = File::open(path).unwrap();
        let handle = scanner.give(file.as_raw_handle());
        let response = scanner.scan(Target::File(FileTarget { handle }));
        assert_eq!(names(&response), ["program"]);
        assert_eq!(response.scanned_bytes, file.metadata().unwrap().len());
        if i == 0 {
            handles = scanner.handle_count();
        }
    }
    assert_eq!(scanner.handle_count(), handles);
}

#[test]
fn scans_processes() {
    // the string is put together at run time, so the program file doesn't
    // contain it as a whole
    let needle = ["c2NhbiBtZS", "BwbGVhc2U"].concat();
    let mut scanner = Scanner::with_rules();
    // SAFETY: plain call without pointers.
    let process = unsafe {
        OpenProcess(
            PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            std::process::id(),
        )
    }
    .unwrap();
    let handle = scanner.give(process.0);
    let response = scanner.scan(Target::Process(ProcessTarget { handle }));
    assert_eq!(names(&response), ["needle"]);
    assert!(response.scanned_bytes > 1 << 20);
    assert!(!needle.is_empty());
}

#[test]
fn goes_on_after_a_failed_scan() {
    let mut scanner = Scanner::with_rules();
    for handle in [0, 0xdead_0000] {
        for target in [
            Target::File(FileTarget { handle }),
            Target::Process(ProcessTarget { handle: 0 }),
        ] {
            let response = scanner.scan(target);
            assert_eq!(response.status(), ScanStatus::Failed);
            assert!(!response.error.is_empty());
        }
    }
    let pong = scanner.call(request::Kind::Ping(PingRequest {}));
    assert!(matches!(pong, response::Kind::Ping(_)));
}

#[test]
fn ends_with_the_pipe() {
    let mut scanner = Scanner::with_rules();
    drop(scanner.child.stdin.take());
    assert!(scanner.child.wait().unwrap().success());

    // the start of the next message is unknown after a malformed one
    let mut scanner = Scanner::with_rules();
    let input = scanner.child.stdin.as_mut().unwrap();
    input.write_all(&u32::MAX.to_le_bytes()).unwrap();
    assert_eq!(scanner.child.wait().unwrap().code(), Some(1));
}
