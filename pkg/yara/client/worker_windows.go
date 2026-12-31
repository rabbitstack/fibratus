/*
 * Copyright 2021-present by Nedim Sabic Sabic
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

package client

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	scannerv1 "github.com/rabbitstack/fibratus/api/scanner/v1"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/key"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
)

const (
	// maxLogLines and maxLogLine limit what the scanner can write to the log.
	maxLogLines = 100
	maxLogLine  = 1024
	// maxValueSize is the size of the largest registry value that is read.
	maxValueSize = 16 << 20
)

// sandboxedWorker is the scanner in the Windows sandbox. It inherits its ends
// of the pipes, and gets the targets as handles.
type sandboxedWorker struct {
	stdin, stdout *os.File
	done          chan struct{}
	exitReason    string
	pid           uint32

	mu     sync.Mutex // guards the handles of proc
	closed bool
	proc   *sys.SandboxedProcess
}

func startWorker(config Config) (worker, error) {
	var pipes [3]struct{ r, w *os.File }
	for i := range pipes {
		r, w, err := os.Pipe()
		if err != nil {
			for _, p := range pipes[:i] {
				closeFiles(p.r, p.w)
			}
			return nil, err
		}
		pipes[i].r, pipes[i].w = r, w
	}
	stdin, stdout, stderr := pipes[0], pipes[1], pipes[2]
	defer closeFiles(stdin.r, stdout.w, stderr.w)

	proc, err := sys.StartSandboxed(config.Path, sys.SandboxOptions{
		Stdin:       windows.Handle(stdin.r.Fd()),
		Stdout:      windows.Handle(stdout.w.Fd()),
		Stderr:      windows.Handle(stderr.w.Fd()),
		MemoryLimit: config.MemoryLimit,
		CPULimit:    config.CPULimit,
	})
	if err != nil {
		closeFiles(stdin.w, stdout.r, stderr.r)
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s is missing. Slim packages don't contain it", ErrUnavailable, config.Path)
		}
		return nil, fmt.Errorf("couldn't start %s: %w", config.Path, err)
	}

	w := &sandboxedWorker{stdin: stdin.w, stdout: stdout.r, done: make(chan struct{}), pid: proc.ID, proc: proc}
	go logOutput(stderr.r)
	go w.wait()
	return w, nil
}

func (w *sandboxedWorker) Read(p []byte) (int, error)  { return w.stdout.Read(p) }
func (w *sandboxedWorker) Write(p []byte) (int, error) { return w.stdin.Write(p) }

func (w *sandboxedWorker) PID() uint32           { return w.pid }
func (w *sandboxedWorker) Done() <-chan struct{} { return w.done }
func (w *sandboxedWorker) ExitReason() string    { return w.exitReason }

func (w *sandboxedWorker) wait() {
	defer close(w.done)
	code, err := w.proc.Wait()
	if err != nil {
		w.exitReason = err.Error()
		return
	}
	w.exitReason = fmt.Sprintf("exit code 0x%x", code)
}

// Kill does nothing once the worker is closed. Its handles could have been
// reused for something else.
func (w *sandboxedWorker) Kill() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	if err := w.proc.Kill(); err != nil {
		log.Warnf("couldn't end the YARA scanner: %v", err)
	}
}

func (w *sandboxedWorker) Close() {
	w.Kill()
	select {
	case <-w.done:
	case <-time.After(closeTimeout):
		// closing the handles would break the wait for the process
		log.Errorf("the YARA scanner with PID %d doesn't end", w.pid)
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	_ = w.proc.Close()
	closeFiles(w.stdin, w.stdout)
}

func (w *sandboxedWorker) Attach(target Target, req *scannerv1.ScanRequest) error {
	switch {
	case target.PID != 0:
		const access = windows.PROCESS_VM_READ | windows.PROCESS_QUERY_LIMITED_INFORMATION
		process, err := sys.OpenProcess(target.PID, access, target.StartTime)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(process) //nolint:errcheck
		shared, err := w.proc.Share(process, access)
		if err != nil {
			return err
		}
		req.Target = &scannerv1.ScanRequest_Process{Process: &scannerv1.ProcessTarget{Handle: uint64(shared)}}
	case target.Path != "":
		file, err := sys.OpenFile(target.Path)
		if err != nil {
			return err
		}
		defer file.Close()
		shared, err := w.proc.Share(windows.Handle(file.Fd()), windows.FILE_GENERIC_READ)
		if err != nil {
			return err
		}
		req.Target = &scannerv1.ScanRequest_File{File: &scannerv1.FileTarget{Handle: uint64(shared)}}
	default:
		req.Target = &scannerv1.ScanRequest_Data{Data: registryData(target)}
	}
	return nil
}

// registryData returns the content to scan. A value that was removed or changed
// since the event is no reason to ignore the part that the event had.
func registryData(target Target) []byte {
	if target.Key == "" {
		return target.Data
	}
	data, err := key.ReadBinary(target.Key, target.Value, maxValueSize)
	if err != nil {
		log.Debugf("only the start of %s is scanned: %v", target, err)
		return target.Data
	}
	if !bytes.HasPrefix(data, target.Data) {
		return target.Data
	}
	return data
}

// logOutput writes the error output of the scanner to the log. The rest is read
// as well, since the scanner would wait for it otherwise.
func logOutput(r io.ReadCloser) {
	defer r.Close()
	lines := bufio.NewReaderSize(r, maxLogLine)
	for range maxLogLines {
		line, _, err := lines.ReadLine()
		if err != nil {
			return
		}
		if len(line) > 0 {
			log.Warnf("YARA scanner: %q", line)
		}
	}
	_, _ = io.Copy(io.Discard, r)
}

func closeFiles(files ...*os.File) {
	for _, f := range files {
		_ = f.Close()
	}
}
