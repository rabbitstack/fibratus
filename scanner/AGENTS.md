# scanner

The YARA scanner process of Fibratus, written in Rust. The [README](README.md) tells what it does and why.

The root [AGENTS.md](../AGENTS.md) applies here too. Its Working agreement, Sensor principles, Git and Self-improvement sections hold as written, and so do the comment and commit message style rules. This file adapts the Go rules to Rust.

## Layout

- `src/wire.rs` reads and writes the messages. `src/messages/` contains the code generated from `api/`. Run `go generate ./api` in the root directory after a change to the schema.
- `src/server.rs` answers the requests one after the other.
- `src/engine.rs` compiles the rules and runs the scans. `src/report.rs` turns the results into responses within the limits.
- `src/memory.rs` walks the memory of a process in blocks.
- `src/sys/` has everything that depends on the platform, and all `unsafe` code. Linux support needs its counterpart there, a socket instead of the pipes, and nothing else.

## Rules

- The scanner parses hostile content. Assume that it will be taken over, and don't give it anything to work with. It must not open files, processes, sockets or registry keys, load libraries or start programs. The sandbox forbids all of that, so code that tries fails in production and not in the tests.
- Decisions belong to the sensor. The scanner doesn't know events, alerts or exclusions, and never acts on a match.
- Keep the scanner separate from systrace. They share no code and no process.
- Bound everything the content can influence. New fields of a response count towards `max_response_size`.
- A failed scan is answered with `SCAN_STATUS_FAILED` and the next request is served. Only a broken pipe or a malformed request ends the process.
- No `unwrap()`, `expect()` or indexing out of bounds outside of tests. A panic ends the process, and the sensor counts it as a crash.
- Every `unsafe` block has a `// SAFETY:` comment.
- **Escalate to a human** before you add a crate or a feature of YARA-X, change the release profile or widen `deny.toml`.
- The YARA-X version is pinned. Read its release notes before an update, since the accepted syntax changes between versions. Compare the matches and the speed on a public rule set before and after.

## Build and test

Run from `scanner/` in PowerShell. `./make.bat ci` runs the checks of CI.

- Unit tests are at the bottom of each file. `tests/protocol.rs` starts the real program.
- The C runtime is linked statically through `.cargo/config.toml`. A `RUSTFLAGS` variable overrides that file, so don't set it.
- `./make.bat fuzz` feeds the request decoder. It needs a nightly toolchain and `cargo-fuzz`.
