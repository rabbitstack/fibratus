/*
 * Copyright 2026 by Mostafa Moradian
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
// counterpart of internal/etw on Windows. It loads the CO-RE programs, attaches
// them, programs the in-kernel approvers and hands raw records from the ring
// buffer to a callback. Decoding records into events, process state and event
// routing are the business of pkg/event and pkg/probe.
//
// Optional in-kernel approvers drop records that cannot match compiled rules or
// the CLI filter, using only positive equality, list, and prefix predicates.
// The spike subdirectory remains as a feasibility prototype.
package ebpf
