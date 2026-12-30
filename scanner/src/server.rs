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

//! Answers the requests of the sensor, one after the other.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use crate::engine::{Engine, Options};
use crate::messages::{
    HelloRequest, HelloResponse, LoadRulesRequest, LoadRulesResponse, PingResponse, Response,
    ScanRequest, ScanResponse, ScanStatus, request, response, scan_request::Target,
};
use crate::{report, sys, wire};

/// Version of the protocol. It changes when the meaning of a message does.
pub const PROTOCOL_VERSION: u32 = 1;

/// Serves the requests until the sensor closes its end of the pipe.
///
/// # Errors
///
/// Fails if the pipe breaks or if a request is malformed. The process has to
/// end then, since the start of the next message isn't known.
pub fn serve(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut server = Server::default();
    while let Some(request) = wire::read_request(&mut input)? {
        let kind = request.kind.map(|kind| server.handle(kind));
        wire::write_response(
            &mut output,
            &Response {
                id: request.id,
                kind,
            },
        )?;
    }
    Ok(())
}

#[derive(Default)]
struct Server {
    limits: HelloRequest,
    engine: Option<Engine>,
}

impl Server {
    fn handle(&mut self, request: request::Kind) -> response::Kind {
        match request {
            request::Kind::Hello(hello) => {
                self.limits = hello;
                response::Kind::Hello(HelloResponse {
                    protocol_version: PROTOCOL_VERSION,
                    engine_version: yara_x::VERSION.to_owned(),
                })
            }
            request::Kind::LoadRules(rules) => response::Kind::LoadRules(self.load_rules(&rules)),
            request::Kind::Scan(scan) => response::Kind::Scan(self.scan(scan)),
            request::Kind::Ping(_) => response::Kind::Ping(PingResponse {}),
        }
    }

    fn load_rules(&mut self, request: &LoadRulesRequest) -> LoadRulesResponse {
        let (engine, errors) = Engine::compile(request.generation, &request.sources);
        // a mistake in the only file must not switch off the detection
        if engine.rules() > 0 || errors.is_empty() || self.engine.is_none() {
            self.engine = Some(engine);
        }
        let mut response = LoadRulesResponse::default();
        if let Some(engine) = &self.engine {
            response.generation = engine.generation();
            response.rules = engine.rules() as u32;
        }
        report::add_errors(
            &mut response,
            errors,
            self.limits.max_response_size as usize,
        );
        response
    }

    fn scan(&self, request: ScanRequest) -> ScanResponse {
        let start = Instant::now();
        let mut response = self
            .scan_target(request, start)
            .unwrap_or_else(|e| ScanResponse {
                status: ScanStatus::Failed.into(),
                error: e.to_string(),
                ..Default::default()
            });
        response.duration_ms = start.elapsed().as_millis().try_into().unwrap_or(u32::MAX);
        response
    }

    fn scan_target(&self, request: ScanRequest, start: Instant) -> io::Result<ScanResponse> {
        // the handle is taken first, so it is closed in any case
        let target = match request.target {
            Some(Target::Process(t)) => Input::Process(sys::process(t.handle)?),
            Some(Target::File(t)) => Input::File(sys::file(t.handle)?),
            Some(Target::Data(data)) => Input::Data(data),
            None => return Err(io::Error::other("the target is missing")),
        };
        let engine = self
            .engine
            .as_ref()
            .ok_or_else(|| io::Error::other("no rules were loaded"))?;
        let options = Options {
            fast: self.limits.fast_scan,
            timeout: Duration::from_millis(request.timeout_ms.into()),
            start,
            max_response_size: self.limits.max_response_size as usize,
        };
        Ok(match target {
            Input::Process(process) => engine.scan_memory(&process, &options)?,
            Input::File(mut file) => {
                let data = read_file(&mut file, self.limits.max_file_size)?;
                engine.scan(&data, &options)
            }
            Input::Data(data) => engine.scan(&data, &options),
        })
    }
}

enum Input {
    Process(sys::Process),
    File(std::fs::File),
    Data(Vec<u8>),
}

/// Reads the file into memory. A mapped file couldn't be changed or deleted by
/// its owner, and cutting it off would crash the scanner.
fn read_file(file: &mut (impl Read + io::Seek), limit: u64) -> io::Result<Vec<u8>> {
    let size = file.seek(io::SeekFrom::End(0))?;
    if size > limit {
        return Err(io::Error::other(format!(
            "the file has {size} bytes, but the limit is {limit}"
        )));
    }
    file.rewind()?;
    let mut data = Vec::with_capacity(size as usize);
    // the file can grow while it is read
    file.take(size).read_to_end(&mut data)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::RuleSource;

    fn server() -> Server {
        Server {
            limits: HelloRequest {
                protocol_version: PROTOCOL_VERSION,
                max_file_size: 1024,
                max_response_size: 64 << 10,
                fast_scan: true,
            },
            engine: None,
        }
    }

    fn load(server: &mut Server, generation: u64, content: &str) -> LoadRulesResponse {
        server.load_rules(&LoadRulesRequest {
            generation,
            sources: vec![RuleSource {
                id: "test.yar".into(),
                namespace: String::new(),
                content: content.into(),
            }],
        })
    }

    fn scan(server: &Server, data: &[u8]) -> ScanResponse {
        server.scan(ScanRequest {
            timeout_ms: 10_000,
            target: Some(Target::Data(data.into())),
        })
    }

    #[test]
    fn keeps_the_rules_if_no_new_one_compiles() {
        let mut server = server();
        assert_eq!(scan(&server, b"evil").error, "no rules were loaded");

        let first = r#"rule a { strings: $a = "evil" condition: $a }"#;
        assert_eq!(load(&mut server, 1, first).rules, 1);

        let response = load(&mut server, 2, "rule broken {");
        assert_eq!((response.generation, response.rules), (1, 1));
        assert_eq!(response.errors.len(), 1);
        assert_eq!(scan(&server, b"evil").matches.len(), 1);

        // removing all rules on purpose is no mistake
        let response = load(&mut server, 3, "");
        assert_eq!((response.generation, response.rules), (3, 0));
        assert_eq!(scan(&server, b"evil").matches.len(), 0);
    }

    #[test]
    fn answers_a_scan_without_target() {
        let response = server().scan(ScanRequest::default());
        assert_eq!(response.status(), ScanStatus::Failed);
        assert_eq!(response.error, "the target is missing");
    }

    #[test]
    fn reads_files_up_to_the_limit() {
        let mut file = io::Cursor::new(vec![1u8; 10]);
        file.set_position(4);
        assert_eq!(read_file(&mut file, 10).unwrap(), [1u8; 10]);
        assert!(read_file(&mut file, 9).is_err());
    }
}
