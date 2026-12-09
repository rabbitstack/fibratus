/*
 * Copyright 2019-2026 by Nedim Sabic Sabic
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

package probe

import (
	"github.com/rabbitstack/fibratus/pkg/fs"
)

// FileInfo stores file information obtained from event state.
type FileInfo struct {
	// Path represents the full file path in object manager format (e.g. \Device\HarddiskDevice1\)
	Path string

	// Type indicates the file type derived from the I/O operation.
	Type fs.FileType

	// IsReparse indicates if the file system wants the name re-parsed.
	IsReparse bool

	// IsRemount indicates the file system wants the name re-evaluated after a
	// volume remount.
	IsRemount bool

	// IsReparseGlobal indicates the name has to be re-parsed from the global
	// object namespace.
	IsReparseGlobal bool

	// ReparseTag is the tag of the reparse point that interrupted the request.
	ReparseTag uint32
}
