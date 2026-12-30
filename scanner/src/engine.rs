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

//! Compiles the rules and runs the scans with YARA-X.

use std::io;
use std::thread;
use std::time::{Duration, Instant};

use yara_x::errors::CompileError;
use yara_x::{Compiler, Rules, ScanError, ScanResults, Scanner, SourceCode, blocks};

use crate::memory::{self, Memory};
use crate::messages::{RuleError, RuleSource, ScanResponse, ScanStatus};
use crate::report;

/// Limits of a scan.
pub struct Options {
    pub fast: bool,
    pub timeout: Duration,
    pub start: Instant,
    pub max_response_size: usize,
}

/// Engine holds the compiled rules.
pub struct Engine {
    rules: Rules,
    count: usize,
    generation: u64,
}

impl Engine {
    /// Compiles the sources. Rules with errors are left out and reported.
    pub fn compile(generation: u64, sources: &[RuleSource]) -> (Engine, Vec<RuleError>) {
        let mut compiler = Compiler::new();
        compiler
            // the content would name files that the scanner can't open
            .enable_includes(false)
            // accept the regular expressions that YARA accepts
            .relaxed_re_syntax(true);

        // going back to an earlier namespace creates a second one with the
        // same name, where rules don't see each other
        let mut sources: Vec<_> = sources.iter().collect();
        sources.sort_by(|a, b| a.namespace.cmp(&b.namespace));

        let mut errors = Vec::new();
        for source in sources {
            compiler.new_namespace(match source.namespace.as_str() {
                "" => "default",
                namespace => namespace,
            });
            let known = compiler.errors().len();
            let code = SourceCode::from(source.content.as_slice()).with_origin(&source.id);
            let _ = compiler.add_source(code);
            errors.extend(compiler.errors()[known..].iter().map(|e| RuleError {
                source_id: source.id.clone(),
                line: line(e, source),
                message: e.title().to_owned(),
            }));
        }

        let rules = compiler.build();
        let count = rules.iter().len();
        let engine = Engine {
            rules,
            count,
            generation,
        };
        (engine, errors)
    }

    pub fn rules(&self) -> usize {
        self.count
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Scans a file or buffer that is in memory as a whole.
    pub fn scan(&self, data: &[u8], options: &Options) -> ScanResponse {
        let mut scanner = Scanner::new(&self.rules);
        scanner.fast_scan(options.fast).set_timeout(options.timeout);
        respond(scanner.scan(data), data.len() as u64, options)
    }

    /// Scans the memory of a process. Matches never cross a gap between regions,
    /// and `filesize`, `uint16()` and most modules are undefined.
    ///
    /// The modules of YARA-X cache results per thread, such as the hashes. Only
    /// the scans of files clear them, so the next process would get the hashes of
    /// the last file. Each scan has its own thread, which starts without any.
    ///
    /// # Errors
    ///
    /// Fails if the thread can't be started.
    pub fn scan_memory(
        &self,
        memory: &(impl Memory + Sync),
        options: &Options,
    ) -> io::Result<ScanResponse> {
        thread::scope(|scope| {
            let scan =
                thread::Builder::new().spawn_scoped(scope, || self.scan_blocks(memory, options))?;
            scan.join()
                .map_err(|_| io::Error::other("the scan panicked"))
        })
    }

    fn scan_blocks(&self, memory: &impl Memory, options: &Options) -> ScanResponse {
        let mut scanner = blocks::Scanner::new(&self.rules);
        scanner.fast_scan(options.fast).set_timeout(options.timeout);

        let mut scanned = 0;
        let result = memory::for_each_block(memory, |address, block, fresh| {
            // the engine only looks at the time while it finds something
            if options.start.elapsed() > options.timeout {
                return Err(ScanError::Timeout);
            }
            scanned += fresh as u64;
            scanner.scan(address, block).map(|_| ())
        });
        match result {
            Ok(()) => respond(scanner.finish(), scanned, options),
            Err(e) => respond(Err(e), scanned, options),
        }
    }
}

/// Returns the line of the error, or zero if it isn't known. An error can also
/// point to other sources, such as the one that defined a rule first.
fn line(error: &CompileError, source: &RuleSource) -> u32 {
    let Some(label) = error
        .labels()
        .find(|l| l.origin() == Some(source.id.as_str()))
    else {
        return 0;
    };
    let before = source.content.iter().take(label.span().start());
    1 + before.filter(|b| **b == b'\n').count() as u32
}

fn respond(
    result: Result<ScanResults<'_, '_>, ScanError>,
    scanned_bytes: u64,
    options: &Options,
) -> ScanResponse {
    let mut response = ScanResponse {
        scanned_bytes,
        ..Default::default()
    };
    match result {
        Ok(results) => {
            response.set_status(ScanStatus::Completed);
            report::add_matches(
                &mut response,
                results.matching_rules(),
                options.max_response_size,
            );
        }
        Err(ScanError::Timeout) => response.set_status(ScanStatus::TimedOut),
        Err(e) => {
            response.set_status(ScanStatus::Failed);
            response.error = e.to_string();
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::fixture::FakeMemory;

    fn source(id: &str, namespace: &str, content: &str) -> RuleSource {
        RuleSource {
            id: id.into(),
            namespace: namespace.into(),
            content: content.into(),
        }
    }

    fn options() -> Options {
        Options {
            fast: true,
            timeout: Duration::from_secs(20),
            start: Instant::now(),
            max_response_size: 64 << 10,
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
    fn keeps_the_good_rules_of_a_broken_source() {
        let (engine, errors) = Engine::compile(
            1,
            &[
                source(
                    "broken.yar",
                    "",
                    "rule good { condition: true }\nrule bad { condition: missing }\nrule uses_bad { condition: bad }",
                ),
                source("include.yar", "", "include \"C:\\\\secret.yar\""),
                source("other.yar", "", "rule other { condition: good }"),
            ],
        );
        assert_eq!(names(&engine.scan(b"", &options())), ["good", "other"]);
        let found: Vec<_> = errors
            .iter()
            .map(|e| (e.source_id.as_str(), e.line))
            .collect();
        assert_eq!(
            found,
            [("broken.yar", 2), ("broken.yar", 3), ("include.yar", 1)]
        );
        assert!(
            errors[0].message.contains("unknown identifier"),
            "{:?}",
            errors[0]
        );
    }

    #[test]
    fn separates_namespaces() {
        let rule = "rule same { condition: true }";
        let (engine, errors) = Engine::compile(
            1,
            &[
                source("a.yar", "one", rule),
                source("b.yar", "", rule),
                source("c.yar", "one", "rule uses { condition: same }"),
                source("d.yar", "one", rule),
            ],
        );
        // only the second rule in the same namespace is a duplicate
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].source_id, "d.yar");
        let response = engine.scan(b"", &options());
        let found: Vec<_> = response
            .matches
            .iter()
            .map(|m| (m.namespace.as_str(), m.rule.as_str()))
            .collect();
        assert_eq!(
            found,
            [("default", "same"), ("one", "same"), ("one", "uses")]
        );
    }

    #[test]
    fn accepts_the_regular_expressions_of_yara() {
        let (engine, errors) = Engine::compile(
            1,
            &[source(
                "a.yar",
                "",
                r"rule a { strings: $a = /foo{}\R/ condition: $a }",
            )],
        );
        assert_eq!(errors, []);
        assert_eq!(names(&engine.scan(b"foo{}R", &options())), ["a"]);
    }

    #[test]
    fn finds_strings_across_blocks_and_regions_once() {
        let (engine, errors) = Engine::compile(
            1,
            &[source(
                "a.yar",
                "",
                r#"rule once { strings: $a = "needle" condition: #a == 1 }
                   rule offset { strings: $a = "needle" condition: for any i in (1..#a): (@a[i] == 0x103ffffd) }"#,
            )],
        );
        assert_eq!(errors, []);

        // at the edge of two blocks
        let mut data = vec![0u8; 5 << 20];
        let at = memory::BLOCK_SIZE - 3;
        data[at..at + 6].copy_from_slice(b"needle");
        let memory = FakeMemory::new(&[(0x1000_0000, &data)]);
        let response = engine.scan_memory(&memory, &options()).unwrap();
        assert_eq!(names(&response), ["once", "offset"]);
        assert_eq!(
            response.matches[0].strings[0].offset,
            (0x1000_0000 + at) as u64
        );
        assert_eq!(response.matches[0].strings[0].data, b"needle");
        assert_eq!(response.scanned_bytes, data.len() as u64);

        // at the edge of two neighbouring regions
        let memory = FakeMemory::new(&[(0x1000, b"xxxnee"), (0x1006, b"dlexxx")]);
        assert_eq!(
            names(&engine.scan_memory(&memory, &options()).unwrap()),
            ["once"]
        );

        // not across a gap
        let memory = FakeMemory::new(&[(0x1000, b"xxxnee"), (0x2000, b"dlexxx")]);
        assert!(names(&engine.scan_memory(&memory, &options()).unwrap()).is_empty());
    }

    #[test]
    fn leaves_modules_and_size_undefined_for_memory() {
        let (engine, errors) = Engine::compile(
            1,
            &[source(
                "a.yar",
                "",
                r#"import "pe"
                   import "hash"
                   rule no_pe { condition: not defined pe.is_pe }
                   rule only_pe { condition: defined pe.is_pe }
                   rule only_hash { condition: defined hash.md5(0, 2) }
                   rule only_size { condition: defined filesize }
                   rule only_header { condition: defined uint16(0) }
                   rule both { strings: $a = "MZ" condition: $a and (filesize < 1MB or not defined filesize) }"#,
            )],
        );
        assert_eq!(errors, []);
        let data = b"MZ and more";
        assert_eq!(
            names(&engine.scan(data, &options())),
            ["only_pe", "only_hash", "only_size", "only_header", "both"]
        );
        let memory = FakeMemory::new(&[(0x1000, data)]);
        assert_eq!(
            names(&engine.scan_memory(&memory, &options()).unwrap()),
            ["no_pe", "both"]
        );
    }

    #[test]
    fn forgets_the_hashes_of_the_previous_scan() {
        let (engine, errors) = Engine::compile(
            1,
            &[source(
                "a.yar",
                "",
                r#"import "hash"
                   import "math"
                   rule md5 { condition: hash.md5(0, 4) == "4034a346ccee15292d823416f7510a2f" }
                   rule entropy { condition: math.entropy(0, 4) == 2.0 }"#,
            )],
        );
        assert_eq!(errors, []);
        assert_eq!(names(&engine.scan(b"evil", &options())), ["md5", "entropy"]);
        let memory = FakeMemory::new(&[(0x1000, b"good")]);
        let response = engine.scan_memory(&memory, &options()).unwrap();
        assert!(names(&response).is_empty(), "{:?}", names(&response));
    }

    #[test]
    fn stops_after_the_timeout() {
        let (engine, _) = Engine::compile(1, &[source("a.yar", "", "rule a { condition: true }")]);
        let memory = FakeMemory::new(&[(0x1000, b"x")]);
        let mut options = options();
        options.timeout = Duration::ZERO;
        let response = engine.scan_memory(&memory, &options).unwrap();
        assert_eq!(response.status(), ScanStatus::TimedOut);
        assert!(response.matches.is_empty());
    }
}
