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

// Package mountinfo parses the table of the mounts that a process sees.
package mountinfo

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// Mount is an entry of the table.
type Mount struct {
	// Root is the directory of the file system that is at the mount point.
	Root string
	// Point is the path of the mount point.
	Point string
	// Type is the type of the file system, such as ext4.
	Type string
	// Options are the ones of the file system, such as the layers of an overlay.
	Options []string
}

// Parse reads a table in the format of /proc/self/mountinfo. A mount hides the former ones
// at the same mount point. Malformed lines are left out.
func Parse(table io.Reader) ([]Mount, error) {
	var mounts []Mount
	s := bufio.NewScanner(table)
	for s.Scan() {
		mount, fs, _ := strings.Cut(s.Text(), " - ")
		m, f := strings.Split(mount, " "), strings.Split(fs, " ")
		if len(m) < 5 || m[3] == "" || m[4] == "" || len(f) < 3 {
			continue
		}
		opts := strings.Split(f[2], ",")
		for i := range opts {
			opts[i] = unescape(opts[i])
		}
		mounts = append(mounts, Mount{Root: unescape(m[3]), Point: unescape(m[4]), Type: f[0], Options: opts})
	}
	if err := s.Err(); err != nil {
		return nil, fmt.Errorf("reading mounts: %w", err)
	}
	return mounts, nil
}

var escapes = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`, `\054`, ",")

// unescape restores the characters that would break the format.
func unescape(s string) string { return escapes.Replace(s) }
