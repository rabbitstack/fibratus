/*
 * Copyright 2026 by Nedim Sabic Sabic
 * https://www.fibratus.io
 * All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Package ebpf is the thin layer over the Linux eBPF instrumentation, the
// counterpart of internal/etw on Windows. The Manager loads the CO-RE programs,
// attaches them to their hooks and hands the raw records of the ring buffer and
// of the task iterator to a callback. The package also defines the binary
// contract with the programs. Turning records into events, process state and
// event routing are the business of pkg/event, pkg/ps and pkg/probe.
//
// All programs are linked into a single object, embedded from the bytecode
// package. Adding an instrumentation point takes a program in c/programs and
// its declaration in the probes package.
package ebpf
