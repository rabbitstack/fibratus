/*
 * Copyright 2020-2021 by Nedim Sabic Sabic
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

package cap

import (
	"context"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/filter"
)

type Writer interface {
	// Write accepts the event, serializes it and write into the ZSTD stream.
	Write(evt *event.Event) error
	// Close disposes all resources allocated by the writer.
	Close() error
	// SetFilter sets the filter evaluated before the event is written to the ZSTD stream.
	SetFilter(f filter.Filter)
}

// Reader offers the mechanism for recovering the state of the capture and replaying all captured events.
type Reader interface {
	// Read returns two channels. The event channel is populated with event instances pulled
	// from the capture. If any error occurs during capture processing, it is pushed to the
	// error channel.
	Read(ctx context.Context) (chan *event.Event, chan error)
	// Close shutdowns the reader gracefully.
	Close() error
	// SetFilter sets the filter evaluated on event decoded from the capture.
	SetFilter(f filter.Filter)
}
