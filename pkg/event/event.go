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

package event

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	capver "github.com/rabbitstack/fibratus/pkg/cap/version"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/util/hostname"
)

// TimestampFormat is the Go valid format for the event timestamp
var TimestampFormat string

// Tags are the key/value pairs attached to the event. They are reserved for the
// transformers. The rest of the sensor must not write to them.
type Tags map[string]string

// String turns event's tags into string.
func (t Tags) String() string {
	var sb strings.Builder
	for k, v := range t {
		sb.WriteString(k)
		sb.WriteString(": ")
		sb.WriteString(v)
		sb.WriteString(", ")
	}
	return strings.TrimSuffix(sb.String(), ", ")
}

// Event encapsulates event's state and provides a set of methods for
// accessing and manipulating event parameters, process state, and tags.
// The fields the pipeline and the evaluators read on every event come first
// and fill exactly one 64-byte cache line.
type Event struct {
	// Num is the monotonic number the pipeline assigns to the event when it
	// is dispatched. It reflects the order in which the events are delivered.
	Num uint64 `json:"num"`

	// Timestamp is the time the event occurred, in nanoseconds since the
	// UNIX epoch. Use Time to get it as time.Time. MarshalJSON writes it as
	// an RFC 3339 string, so the field can't be decoded from the payload.
	Timestamp int64 `json:"-"`

	// Flags is the bitmask of the traits detected on the event, such as the
	// evasion types.
	Flags Flags `json:"-"`

	// PID is the identifier of the process that generated the event.
	PID uint32 `json:"pid"`

	// Tid is the thread identifier of the thread that generated the event.
	Tid uint32 `json:"tid"`

	// Type is the internal representation of the event. This field should be
	// ignored by serializers.
	Type Type `json:"-"`

	// CPU designates the processor logical core where the event was originated.
	CPU uint16 `json:"cpu"`

	// Params stores the collection of event parameters.
	Params Params `json:"-"`

	// PS represents process' metadata and its allocated resources such as handles, DLLs, etc.
	PS *pstypes.PS `json:"ps,omitempty"`

	// Callstack represents the call stack for the thread that generated the event.
	Callstack callstack.Callstack `json:"callstack,omitempty"`

	// Tags represents any tags that are meaningful to this event.
	Tags Tags `json:"tags"`
}

// Time returns the event timestamp as local time.
func (e *Event) Time() time.Time { return time.Unix(0, e.Timestamp) }

// Name returns the human friendly event name.
func (e *Event) Name() string {
	return e.Type.String()
}

// Category designates the category to which this event pertains.
func (e *Event) Category() Category {
	return table[e.Type].Category
}

// Subcategory designates the subcategory to which this event pertains.
func (e *Event) Subcategory() Subcategory {
	return table[e.Type].Subcategory
}

// Description is the short explanation that describes the purpose of the event.
func (e *Event) Description() string {
	return table[e.Type].Description
}

// Reset clears the event for reuse while keeping the backing arrays. Drops strings,
// slices and info pointers so nothing is pinned.
func (e *Event) Reset() {
	e.Num, e.Timestamp, e.Flags = 0, 0, 0
	e.PID, e.Tid, e.CPU = 0, 0, 0
	e.Type = 0

	e.Callstack.Release()

	clear(e.Params)
	e.Params = e.Params[:0]

	clear(e.Tags)

	e.PS = nil
}

// Clone returns a deep copy that is safe to retain after the pipeline has
// recycled the original (sequence rules, async sinks, anything that outlives
// the handler call). PS is shared by design as it belongs to the state store.
func (e *Event) Clone() *Event {
	c := &Event{}
	e.CopyTo(c)
	return c
}

// CopyTo makes c the deep copy of the event that Clone returns, but reuses
// the storage of c. The callers that keep many events, such as the callstack
// linker, recycle them this way instead of allocating a clone per event.
func (e *Event) CopyTo(c *Event) {
	c.Num, c.Timestamp, c.Flags = e.Num, e.Timestamp, e.Flags
	c.PID, c.Tid, c.CPU = e.PID, e.Tid, e.CPU
	c.Type, c.PS = e.Type, e.PS

	c.Params = append(c.Params[:0], e.Params...)
	for i := range c.Params {
		c.Params[i].Value = c.Params[i].Value.Clone()
	}

	c.Callstack = append(c.Callstack[:0], e.Callstack...)

	clear(c.Tags)
	if len(e.Tags) > 0 {
		if c.Tags == nil {
			c.Tags = make(Tags, len(e.Tags))
		}
		maps.Copy(c.Tags, e.Tags)
	}
}

// String returns event's string representation.
func (e *Event) String() string {
	if e.PS != nil {
		return fmt.Sprintf(`
		Num: %d
		Pid: %d
		Tid: %d
		Type: %s
		CPU: %d
		Name: %s
		Category: %s
		Description: %s
		Host: %s
		Timestamp: %s
		Params: %s
		Tags: %s
	    %s
		Callstack: %s
	`,
			e.Num,
			e.PID,
			e.Tid,
			e.Type,
			e.CPU,
			e.Name(),
			e.Category(),
			e.Description(),
			hostname.Get(),
			e.Time(),
			e.Params,
			e.Tags,
			e.PS,
			e.Callstack,
		)
	}
	return fmt.Sprintf(`
		Num: %d
		Pid: %d
		Tid: %d
		Type: %s
		CPU: %d
		Name: %s
		Category: %s
		Description: %s
		Host: %s
		Timestamp: %s
		Params: %s
		Tags: %s
		Callstack: %s
	`,
		e.Num,
		e.PID,
		e.Tid,
		e.Type,
		e.CPU,
		e.Name(),
		e.Category(),
		e.Description(),
		hostname.Get(),
		e.Time(),
		e.Params,
		e.Tags,
		e.Callstack,
	)
}

// LogString returns the representation of the event for the log file. The logs
// can leave the host, so the command lines and the environment of the process
// are left out, since they often hold secrets.
func (e *Event) LogString() string {
	pars := slices.Clone(e.Params)
	pars.Remove(params.Cmdline)
	var ps string
	if e.PS != nil {
		ps = e.PS.LogString()
	}
	return fmt.Sprintf(`
		Num: %d
		Pid: %d
		Tid: %d
		CPU: %d
		Name: %s
		Category: %s
		Host: %s
		Timestamp: %s
		Params: %s
		Tags: %s
	    %s
		Callstack: %s
	`,
		e.Num,
		e.PID,
		e.Tid,
		e.CPU,
		e.Name(),
		e.Category(),
		hostname.Get(),
		e.Time(),
		pars,
		e.Tags,
		ps,
		e.Callstack,
	)
}

// StringShort returns event's string representation
// by removing some irrelevant event/process fields.
func (e *Event) StringShort() string {
	if e.PS != nil {
		return fmt.Sprintf(`
		Num: %d
		Pid: %d
		Tid: %d
		Name: %s
		Category: %s
		Host: %s
		Timestamp: %s
		Parameters: %s
    %s
	`,
			e.Num,
			e.PID,
			e.Tid,
			e.Name(),
			e.Category(),
			hostname.Get(),
			e.Time(),
			e.Params,
			e.PS.StringShort(),
		)
	}
	return fmt.Sprintf(`
		Num: %d
		Pid: %d
		Tid: %d
		Name: %s
		Category: %s
		Host: %s
		Timestamp: %s
		Parameters: %s
	`,
		e.Num,
		e.PID,
		e.Tid,
		e.Name(),
		e.Category(),
		hostname.Get(),
		e.Time(),
		e.Params,
	)
}

// Empty return a pristine event instance.
func Empty() *Event {
	return &Event{PS: &pstypes.PS{}}
}

// NewFromCapture recovers the event instance from the capture byte buffer.
func NewFromCapture(buf []byte, ver capver.Version) (*Event, error) {
	e := &Event{}
	if err := e.UnmarshalRaw(buf, ver); err != nil {
		return nil, err
	}
	return e, nil
}

// SetParam sets the parameter value. The parameter type, flags, and
// enumeration are described by the event schema in the event table. If the
// schema doesn't declare the parameter, it is appended to the parameters.
func (e *Event) SetParam(name string, v params.Value) {
	e.Params.SetByName(name, v)
}

// GetParamAsString returns the specified parameter value as string.
// Parameter values are resolved according to their types. For instance,
// if the parameter type is `Status`, the system error code is converted
// to the error message.
// Returns an empty string if the given parameter name is not found
// in event parameters.
func (e *Event) GetParamAsString(name string) string {
	return e.Params.FormatByName(name)
}

// GetFlagsAsSlice returns parameter flags as a slice of bitmask string values.
func (e *Event) GetFlagsAsSlice(name string) []string {
	return strings.Split(e.GetParamAsString(name), "|")
}

// GetParamAsUint64 returns the uint64 value of the given parameter.
func (e *Event) GetParamAsUint64(name string) uint64 {
	return e.Params.GetUint64ByName(name)
}

// GetParamAsUint32 returns the uint32 value of the given parameter.
func (e *Event) GetParamAsUint32(name string) uint32 {
	return e.Params.GetUint32ByName(name)
}
