/*
 * Copyright 2019-2020 by Nedim Sabic Sabic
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

package elasticsearch

import (
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

func getBatch() *event.Batch {
	ts, _ := time.Parse(time.RFC3339, "2018-05-03T15:04:05.323Z")
	evts := make([]*event.Event, 3)
	for i := range evts {
		evts[i] = &event.Event{
			Type:      event.Openat,
			PID:       2436,
			Tid:       2436,
			Num:       uint64(i),
			Timestamp: ts.UnixNano(),
			Params:    event.ParamsOf(event.NewParam(params.FilePath, params.Path, params.Str("/etc/passwd"))),
			PS: &pstypes.PS{
				PID:     2436,
				Ppid:    1,
				Name:    "cat",
				Exe:     "/usr/bin/cat",
				Cmdline: "cat /etc/passwd",
				Args:    []string{"cat", "/etc/passwd"},
				Envs:    map[string]string{"HOME": "/root"},
			},
		}
	}
	return event.NewBatch(evts...)
}
