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
	"encoding/json"
	"expvar"
	"sync/atomic"
)

// Stats stores numerous probe runtime statistics.
type Stats struct {
	MmapRundowns atomic.Uint32
	FileRundowns atomic.Uint32
	KCBRundowns  atomic.Uint32

	FileObjectsUnresolved atomic.Uint64

	Approver ApproverStats
}

func (s *Stats) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		MmapRundowns uint32 `json:"mmap.rundowns"`
		FileRundowns uint32 `json:"file.rundowns"`
		KCBRundowns  uint32 `json:"kcb.rundowns"`

		FileObjectsUnresolved uint64 `json:"file.objects.unresolved"`
	}{
		MmapRundowns:          s.MmapRundowns.Load(),
		FileRundowns:          s.FileRundowns.Load(),
		FileObjectsUnresolved: s.FileObjectsUnresolved.Load(),
		KCBRundowns:           s.KCBRundowns.Load(),
	})
}

func (s *Stats) ExpvarPublish() {
	expvar.Publish("probe", expvar.Func(func() any { return s }))
}
