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
	"fmt"
	"time"
)

// Target is what gets scanned. It is only opened when its turn comes, so the
// queue holds no handles. Exactly one of PID, Path and Data is set.
type Target struct {
	// PID is the process whose memory is scanned.
	PID uint32
	// StartTime is when the process started. The scan is skipped if the
	// identifier belongs to another process by now. It isn't checked if zero.
	StartTime time.Time
	// Path is the file that is scanned.
	Path string
	// Data is the content that is scanned.
	Data []byte
	// Key and Value are set if Data is only the start of a registry value. The
	// rest is read when the scan starts.
	Key, Value string
}

func (t Target) String() string {
	switch {
	case t.PID != 0:
		return fmt.Sprintf("process %d", t.PID)
	case t.Path != "":
		return "file " + t.Path
	case t.Key != "":
		return "registry value " + t.Key
	}
	return fmt.Sprintf("buffer with %d bytes", len(t.Data))
}

type targetKey struct {
	pid   uint32
	start int64
	path  string
}

// key identifies the process or the file. Contents don't have a key.
func (t Target) key() (targetKey, bool) {
	key := targetKey{pid: t.PID, path: t.Path}
	if t.PID != 0 && !t.StartTime.IsZero() {
		key.start = t.StartTime.UnixNano()
	}
	return key, t.PID != 0 || t.Path != ""
}
