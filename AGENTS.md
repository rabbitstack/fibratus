# Fibratus

Fibratus is a security sensor for realtime threat and advanced adversary tradecraft detection and protection. It consumes kernel telemetry (ETW on Windows, eBPF on Linux), enriches it, evaluates detection rules and YARA scans, and emits alerts, events and response actions. It is a critical component running on the machine, so correctness and performance come before convenience.

## Working agreement

- Write high quality, idiomatic, concise and efficient Go. Prefer the simplest design that is correct and fast. No speculative abstractions.
- The code is the source of truth for structure, style and architecture. Read the neighbouring code and match its conventions. Don't copy a legacy pattern into new code if it breaks the Performance or Sensor principles sections. Mention it and ask instead of refactoring unrelated code. Where existing code falls short on performance, quality, or safety, the agent should not replicate it.
- Apply established best practices and design patterns where they pay for themselves. Skip them where they only add indirection.
- **Escalate to a human** instead of guessing when a decision is important or hard to reverse. This includes:
  - changes to the rule DSL, rule fields, event schema or configuration format
  - new dependencies, new build tags, binaries, or anything that touches cgo
  - response actions and other security-sensitive behaviour
  - trading correctness, memory or latency on a hot path for something else
- Keep diffs focused. Don't refactor unrelated code or reformat files you aren't changing.

## Performance

The sensor shares the host with the workloads it protects, so CPU, memory and latency overhead are product features. Hot paths are the trace and eBPF record callbacks, the pipeline, the probe sink, the event handlers (symbolizer, rule engine), enrichment and the process state snapshotter.

- Drop early. Filter events as close to the source as possible (approvers, event-type scoping) before they are parsed, enriched or allocated.
- Do expensive work lazily and once. Callstack symbolization, PE parsing, signature verification and YARA scans run only when a rule or signal needs them, and their results are cached with a bound.
- Keep per-event work on the sink short. The probe sink and the event handlers share one goroutine. If it falls behind, the pipeline fills up to `MaxPending`, producers block in `Acquire` and the trace session/eBPF ring buffer can start dropping events. Move slow work into an event consumer.
- Measure, don't guess. Profile with `pprof` (CPU, alloc, heap), and validate claims with benchmarks (`-bench -benchmem`, compare with `benchstat`) and `go build -gcflags=-m` for escape analysis. Include the numbers when a change is motivated by performance.

### Mechanical sympathy

Write hot paths with the hardware in mind:

- Keep allocations to a minimum. Preallocate slices and maps with known capacity, reuse buffers, avoid `fmt`, interfaces and closures on hot paths, and avoid string concatenation, interface boxing, and conversions that copy.
- Pool hot, short-lived objects with `sync.Pool` (see `pkg/sys/etw/record_pool.go`). When one goroutine releases what another acquires, `sync.Pool` misses its per-P cache. Hand the objects back through a bounded free list instead (see the event free lists in `pkg/pipeline/stage.go`). Reset state on release, and drop outlier-sized buffers instead of repooling them.
- Mind struct layout. Order fields to avoid padding (largest alignment first), keep hot fields together, and pad or split fields written by different goroutines so they don't share a cache line.
- Prefer contiguous data and index-based access over pointer chasing. Keep critical sections short and don't allocate or log while holding a lock.

## Style

- Idiomatic Go, `gofmt -s`. Run `make fmt` (Linux) or `./make.bat fmt` (Windows).
- Return errors, wrap with context, don't panic in library code. Handle every error a sensor can hit at runtime.
- Comments explain *why*, not *what*. Keep them short, five lines at most. Don't narrate the change, reference tickets or workstreams, or restate the code.
- Write comments and commit messages like a human engineer, not an AI. Use short, plain sentences and end them with a period. Don't join clauses with `;`, ` - ` or `—`. Split them into separate sentences instead.
  - Bad: `Apply best practices where they apply; skip them where they don't`
  - Good: `Apply best practices where they apply. Skip them where they don't.`
- Every source file starts with the Apache 2.0 license header. Copy it from a neighbouring file.
- Logging uses `logrus`

Example of the expected density, structure, and style can be observed in the source file `pkg/pipeline/pipeline.go`.

## Platforms

- Windows (ETW) is the mature backend. Linux (eBPF, `internal/ebpf` and `pkg/probe/probe_linux.go`) is young and has gaps, but it is a first-class target and will be built out. Don't regress either, and don't assume Windows-only behaviour in shared code.
- Keep platform-neutral logic in unsuffixed files. Platform code goes in `_windows.go` / `_linux.go` files (or `//go:build` constraints), with a stub when the other platform needs the symbol. Embrace the current platform isolation principles with base types encapsulating the shared boundaries. For example, `BaseConfig`.
- Check both platforms compile: `GOOS=windows go build ./...` and `GOOS=linux go build ./cmd/fibratus`. Some Windows-only packages have no Linux stubs, so `GOOS=linux go build ./...` fails.
- Declare every Windows API the sensor calls in `pkg/sys` (ETW APIs in `pkg/sys/etw`) as a `//sys` directive in `syscall.go`, and regenerate `zsyscall_windows.go` with `go generate` (`mkwinsyscall`). Never hand-edit the generated file or call `windows.NewLazySystemDLL`/`NewProc` outside it in non-test code. Use `golang.org/x/sys/windows` directly when it already exports the API. Put the structs, constants and thin wrappers next to the directives in `pkg/sys`, so the higher packages never deal with raw handles or return codes.
- Optional features sit behind build tags: `filament`, `cap`, `yara`. Default builds must not require cgo. Tagged files need a `!tag` counterpart (see `pkg/yara/scanner_unsupported.go`).

## Layout

- `cmd/fibratus`: entrypoint and CLI commands.
- `pkg/`: main source. The core packages are `probe` (the platform event source), `pipeline` (event pool and reorderer), `probehandlers` (handler IDs), `event`, `filter`, `rules`, `ps`, `symbolize`, `yara`, `cap`, `aggregator`, `outputs` and `alertsender`.
- `pkg/sys/etw` defines the raw ETW records and `pkg/sys` contains low-level OS API code. The raw eBPF records live in `internal/ebpf/event.go`.
- `pkg/pe` and `pkg/elf` read executable files. Anybody can craft these, so they limit whatever they read.
- `internal/etw` and `internal/ebpf` are thin layers over the trace sessions and the eBPF programs. None of them know about events or process state.
- `internal/app` wires the probe, handlers and consumers together. `Sensor` is the detection service and `CLI` the interactive commands, so sensor-only behaviour goes in `Sensor.Run` and `Sensor.Shutdown`. `internal/evasion` is the evasion scanner handler.
- `rules/`: detection rules (YAML files) and macros.
- `filaments/`: Python filaments.
- `configs/`: shipped configuration.
- `docs/`: documentation site sources.
- `test/`: Python system tests.
- `init/`: systemd unit.
- `build/`: packaging, one directory per format (`msi`, `deb`, `rpm`, `arch`, `nix`). `make install` decides which files the Linux packages contain and where they go. Shipped rules are configuration files, so edits survive an upgrade. Update `vendorHash` in `build/nix/package.nix` whenever `go.mod` changes.

## Build, test, lint

Linux (`Makefile`):

```
make                  # build ./cmd/fibratus/fibratus
make test             # unit tests
make test-race
make lint
make test-integration # root, kernel 5.18+ with BTF
make pkg              # deb and rpm, needs dpkg-deb and rpmbuild
make pkg-arch         # needs Arch Linux
```

Windows (`make.bat`, from PowerShell; select features with `$env:TAGS="filament,cap,yara"`):

```
./make                   # build
./make unit-test
./make integration-test  # tag: integration
./make lint
```

- Tests for a source file live in its matching `<file>_test.go` (`trace.go` in `trace_test.go`). Don't create a separate test file per function.
- Add or update tests with every change. Use `testify` (`require`/`assert`) and table-driven subtests. Add benchmarks for hot-path code and fuzz targets for parsers (see Sensor principles).
- Integration tests live in `*_integration_test.go` (build tag `integration` on both platforms). Probe tests use the fixtures in `pkg/probe/_fixtures`.
- Lint config is `.golangci.yml`. Leave no new findings.

## eBPF

- Sources are in `internal/ebpf/c`. Format them with `make fmt-ebpf`. They are linked into a single object, `internal/ebpf/bytecode/probe.o`, which is committed and embedded in the binary.
- Regenerate with `make ebpf` using clang 22 only. It also needs `bpftool` and the LLVM binutils. A different clang major rewrites the object.
- A record is a header, the task and the parameters. `internal/ebpf/event.go` mirrors `struct event_hdr` and `struct task_ctx`. The order of the descriptors in `pkg/event/params/metainfo_linux.go` and of the reads in `pkg/ps/mapper_linux.go` mirrors the write order in the programs. Change both sides together. The unit tests compare the Go structs with the BTF of the object.
- To add a syscall, write the program in `internal/ebpf/c/programs/syscalls`, map its 32-bit number in `helpers/syscall.h`, give it a file with its probes in `internal/ebpf/probes`, and describe the event in `pkg/event/{types,metainfo}_linux.go` and its parameters in `pkg/event/params/metainfo_linux.go`. The variants of a syscall share one event, or else they could be used to dodge a rule. Only give it approvers in `pkg/rules/approvers_linux.go` if you have measured that it occurs often. Resolve descriptors and PIDs among the arguments in the program. Only the caller knows what they refer to, and in a container its PIDs aren't the ones of the host. The path of a mapped file comes from `arena__store_mapped_file_param`, because overlayfs maps another file than the one that was opened.
- To add an attribute to the process state, append it to the task info in `helpers/task.h`, read it in the same order in `pkg/ps/mapper_linux.go` and `internal/ebpf/ebpftest/record.go`, and keep it in `pkg/ps/types/types_linux.go`. What a child inherits stays empty on fork and is copied from the parent by `keepProgram` in `pkg/ps/snapshotter_linux.go`. What can change without a fork or an execution belongs to the task context, because every record carries it.
- The process state only changes in `handleEvent` in `pkg/probe/probe_linux.go`. Every thread has credentials of its own. An event shows the process with the ones of the thread that caused it, while the state keeps those of the main thread. An event that merely serves the state has the flag `OnlyState` and is part of `is_state_event` in `maps/maps.h`, so that a lost record leads to a scan.
- The callstack is the last part of a record. `helpers/callstack.h` appends it if the policy of the event type asks for it, `pkg/event/callstack_linux.go` decodes it and `pkg/symbolize/symbolizer_linux.go` names the functions. To give another syscall a callstack, call `arena__store_callstack` right before the record is submitted, and set `HasCallstack` in `pkg/event/metainfo_linux.go`. An address on the stack is the one behind a call, so look up the byte in front of it. Many libraries are built without frame pointers. If the second frame had to be searched for, it can be wrong, and whoever shows it has to say so.
- Look up memory with `region__lookup`. `bpf_find_vma` alone fails while another thread changes the memory map, so a few threads that keep calling `mprotect` would hide every callstack. The tree that it falls back to exists since 6.1.
- Runtime requires Linux 5.18+, kernel BTF and x86-64. Check for the kernel features, not for the version. Keep the build free of clang and kernel headers. Fibratus can also be built inside WSL2 environment.
- The programs must load on the oldest supported kernel, whose verifier is stricter than the recent ones. Run the integration tests on it after changing them. Loading them isn't enough. Verifiers before 6.6 can take code in a `bpf_loop` callback for dead and remove it.
- The verifier gives up after a million instructions, and how many it needs differs widely between kernels. 6.19 took more than ten times as many as 6.18 for a loop whose paths left different values on the stack. Put such a part into a static function that isn't inlined, like `arena__store_stream_params` in `helpers/stream.h`, and load the programs on the recent kernels too. `TestVerifierEffort` fails if a program takes more than 100,000. Adding `zero` to a number makes the verifier forget its value, which spares it from examining the rest once per value.
- All nested calls together get 512 bytes of stack. Keep larger state in the arena, like `helpers/region.h`. Every function that starts a loop needs a context of its own, because verifiers since 7.1 reject one that is passed down.

## Detection rules

Rules live in `rules/`, shared macros in `rules/macros/macros.yml`, and Linux rules and macros in `rules/linux/`. Read `rules/README.md` and `docs/rules.md` first, and copy the shape of an existing rule of the same kind (single event or `sequence`) instead of inventing a layout.

**Detect the technique, not the tool**

- Model the behaviour, not a product. Ask what the attacker must do for this technique to work whatever tool performs it, and anchor the condition on that invariant: the API or syscall path (via the callstack), handle access mask, memory protection and region type, or the file, registry or module artifact the technique requires.
- Tool names, default file names, hashes, mutexes, pipe names and command-line flags are trivially changed. Don't make them the condition. At most use them to narrow an already behavioural condition, and put the tool itself in `references`.
- Think in variants: renamed binaries, direct and indirect syscalls, alternative APIs with the same effect.
- Be precise on false positives. Assume an enterprise host with browsers, installers, developer tools and other security agents. Exclude known-good behaviour with specific paths and signers, not broad wildcards.

**Writing the rule**

- Scope the event type first, using a macro (`open_process`, `load_dll`, `create_file`, `spawn_process`). A rule without an event scope is discarded by the engine.
- Prefer macros over raw expressions. If the same expression shows up in a second rule, add a macro instead of copying it.
- Order cheap, selective predicates first and expensive ones (`thread.callstack.*`, `get_reg_value`, YARA, PE fields) last, so lazy evaluation skips them.
- Match Windows paths case-insensitively with `imatches` / `iin` and the `?:\\` drive wildcard, as the existing rules do. Don't mix Windows and Linux fields, events or macros in one rule.
- Don't add `action` (`kill`, `isolate`) without human sign-off. Alerting is the default.
- Rule structure is reflected in the existing YAML files and more guidelines can be found in `rules/README.md`.

## Docs

- Behaviour, field, function or config changes must update the matching page under `docs/`. Use relative links. The docs engine validates them.

- Docs changes don't land in the current PR. Commit them separately to the `docs-<release-version>` branch. The static renderer publishes to https://docs.fibratus.io as soon as docs change, so they must not show up before the release. If that branch doesn't exist yet, ask the user before creating it.

## Sensor principles

Fibratus runs privileged on production hosts and is itself a target. Design for that.

**Safety and resilience**

- Never take the host down or starve it. Bound every queue, cache, buffer and goroutine count. Unbounded growth is a bug.
- Degrade gracefully under load. Make drops observable.
- Recover from bad input per event, not per process. A malformed record or a rule that fails to evaluate must not stop the pipeline.
- Own every goroutine. Clear start, `context` or close-channel shutdown, no leaks. Use `-race` and prefer ownership over shared state with locks.
- Event ordering matters for correlation (sequences, callstack symbolization, process state). The pipeline reorders events by timestamp across sources inside a bounded window (`Slack`, `Lag`, `MaxPending`). It can still release a late event out of order, so don't assume strict order beyond that and document where the code relies on it.

**Hostile input**

- All telemetry is attacker-influenced: process names, command lines, paths, registry values, PE headers, callstacks, memory contents. Bounds-check every parse, cap sizes, and never trust lengths from the payload.
- Be careful with `unsafe`, raw pointers and cgo. Confine them to small, tested helpers and document the invariant they rely on.
- Treat rule, config, capture and filament files as untrusted-by-default input: validate on load and fail with a clear error.
- Assume the adversary knows Fibratus. Consider evasion (direct and indirect syscalls, callstack spoofing, ETW tampering, unhooking, timing) when adding detections, and keep the tamper-resistance of the sensor itself in mind.

**Security of the sensor**

- Least privilege: request only the capabilities and privileges a feature needs.
- Response actions (`kill`, `isolate`) must be precise, auditable and hard to trigger by accident. Guard against killing critical system processes and cutting off the host from itself.
- Don't log secrets or full command lines and environments by default. Logs and outputs can leave the host.
- Keep dependencies minimal and pinned. Vet any new one for maintenance, license (Apache 2.0 compatible) and supply-chain risk.

**Architecture and design**

- **Single responsibility and layering.** Every package, type and function has one job and one reason to change. Dependencies point one way along the event flow (raw records, probe, handlers and consumers, outputs): lower layers never import higher ones, and platform code never leaks upward, so the rule engine can't tell whether events came from ETW or eBPF. If a function mixes parsing, policy and I/O, split it. If a type needs "and" to describe it, split it. An import cycle is a layering bug, not something to work around.
- **Reuse before writing.** Search before you add. Check the standard library (`slices`, `maps`, `strings`, `sync/atomic`), `pkg/util/*` (wildcard, sets, bitmap, bytes, stringcache, hashers and friends), and the dependencies already in `go.mod`. Extend an existing helper rather than writing a near-duplicate, and consolidate if you find two copies. The same applies to rules: pull in a macro before spelling out a raw condition. A new dependency is the last resort and needs a human decision.
- **Patterns must earn their place.** Introduce an abstraction only for a problem the code has today: a second implementation, a seam a test actually needs, or a measured win. No factories, builders, registries, or single-implementation interfaces "for the future". Plain functions and structs are the default. Anything that adds indirection on a hot path must be justified by a benchmark, and a non-obvious pattern gets a one-line comment saying why it is there.
- Respect the event flow (see Layout). New behaviour belongs in the stage that owns it, not in a shortcut across stages.
- **Extend the sensor through the probe contracts** in `pkg/probe/consumer.go`. Give each implementation a `probehandlers.ID` and register it in `internal/app` with `AddEventHandler` or `AddEventConsumer`.
  - `EventHandler` sees every event synchronously on the probe's dispatch goroutine, in registration order. The first error stops the dispatch. Order matters, so the symbolizer is registered before the rule engine. Use it only for cheap, order-sensitive work.
  - `EventConsumerHandler` gets only the types in `EventTypes()`, on its own goroutine, through a queue sized by `ChanSize()`. The probe sends it a clone and drops the event when the queue is full. Use it for slow, bursty or I/O-bound work.
  - The pipeline recycles an event as soon as `Handle` returns. Anything that keeps an event past the call, must `Clone()` it first.
- Define other interfaces at the consumer and keep them small. The alert sender and output interfaces are examples. Inject dependencies rather than using globals so components can be tested in isolation.
- Keep OS-specific code in the probe and the raw layers so the handlers, consumers, rule engine, filters and outputs stay platform-neutral.
- Share state via the process snapshot and cache, not by re-deriving it per event. Caches need a size bound, eviction and invalidation rules.
- Prefer fixed-size, preallocated structures where limits are known (event params, callstack frames).
- Persisted and wire formats (capture files, config, rule schema, alert and output payloads) are versioned. Evolve them additively, gate changes on version (`capver`, rule `min-engine-version`), and never break existing captures or rules silently.

**Testing and verification**

- All new or changed code ships with tests. No exceptions for "small" changes. A bug fix starts with a failing test that reproduces it.
- Use Go's built-in tooling: table-driven tests with `t.Run`, `go test -race`, `-cover` to find untested branches, benchmarks (`testing.B`, `-benchmem`, compare with `benchstat`), and native fuzzing (`testing.F`, `go test -fuzz`).
- Add a benchmark for any hot-path or allocation-sensitive code, and report before/after numbers. Add a fuzz target for every parser, decoder, deserializer and filter or rule grammar entry point; commit the interesting corpus under `testdata/fuzz`.
- Test concurrency, error paths, resource limits and malformed input, not just the happy path. Fuzz parsers and decoders where practical.
- The Python test framework in `test/` runs system tests that verify the full Fibratus sensor end to end. Use it for behaviour that unit/integration tests can't cover.
- State what you could not verify (platform, privilege, kernel version) instead of assuming it works.

## Git

- Commit messages and PR titles follow Conventional Commits with an optional scope: `feat(event): Add thread start address parameter`, `fix(etw): Derive event type from the released event record`. CI validates PR titles.
- Keep commit messages short: the crux only, five lines at most. No walls of text, no reasoning process or step-by-step narration. Follow the sentence style from Style for plain sentences, no `;` or ` - ` joins. Wrap each line inside the detailed commit message at 72-75 characters.
- Don't add `Co-Authored-By`, `Generated with Claude` or any other Claude/AI trailer or attribution to commit messages or PR bodies.
- Keep history clean: fold typo fixes into the commit they belong to rather than stacking fix-up commits.
- The PR body follows `.github/PULL_REQUEST_TEMPLATE.md`. Mark the relevant `/kind` and `/area` lines and drop the rest.
- Base work on `master`. Never force-push shared branches or rewrite history you didn't create.

## Self-improvement expectation

When AI agents are working on any task (reviewing, designing the spec, writing code, running tests), if there is a gap or inaccuracy in an `AGENTS.md` or skill file, fix it, either in the same PR or as a follow-up. Small, incremental improvements are preferred over large rewrites. This creates a feedback loop where every session leaves the context more accurate for the next one.
