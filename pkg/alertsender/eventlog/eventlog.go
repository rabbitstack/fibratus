//go:build windows

/*
 * Copyright 2019-2024 by Nedim Sabic Sabic and Contributors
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

package eventlog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"
	"unicode/utf16"

	"github.com/rabbitstack/fibratus/pkg/alertsender"
	evlog "github.com/rabbitstack/fibratus/pkg/util/eventlog"
	"golang.org/x/sys/windows"
)

const minIDChars = 12

// categoryID specifies the default category number for the published event record
const categoryID = 1

// maxMessageSize is the maximum number of UTF-16 code units in the message.
// The documented limit is 31839, but the whole record must fit in a 64 KB
// chunk of the log. Windows discards the larger record without an error. The
// size of the rest of the record depends on the source and the host name.
const maxMessageSize = 31000

// ellipsis is appended to the shortened strings.
const ellipsis = "..."

type eventlog struct {
	log    windows.Handle
	config Config
}

func init() {
	alertsender.Register(alertsender.Eventlog, makeSender)
}

func makeSender(config alertsender.Config) (alertsender.Sender, error) {
	c, ok := config.Sender.(Config)
	if !ok {
		return nil, alertsender.ErrInvalidConfig(alertsender.Eventlog)
	}
	sourceName, err := windows.UTF16PtrFromString(evlog.Source)
	if err != nil {
		return nil, fmt.Errorf("could not convert source name: %v", err)
	}

	err = evlog.Install(evlog.Levels)
	if err != nil {
		if !errors.Is(err, evlog.ErrKeyExists) {
			return nil, err
		}
	}

	h, err := windows.RegisterEventSource(nil, sourceName)
	if err != nil {
		return nil, fmt.Errorf("could not register event source: %v", err)
	}
	return &eventlog{log: h, config: c}, nil
}

// Send logs the alert to the eventlog.
func (s *eventlog) Send(alert alertsender.Alert) error {
	var code uint16
	// despite the event id is 4-byte long
	// we can only use 2 bytes to store the
	// event code. Calculate the hash
	// of the event code from alert identifier
	// but keeping in mind collisions are
	// possible since we're mapping a larger
	// space to a smaller one
	if len(alert.ID) > minIDChars {
		// assume alert ID has the UUID format
		// where we build the short version by
		// taking the first 12 characters
		id := strings.ReplaceAll(alert.ID, "-", "")
		h := crc32.ChecksumIEEE([]byte(id[:minIDChars]))
		// take the lower 16 bits of the CRC32 hash
		code = uint16(h & 0xFFFF)
	}

	msg, err := s.message(alert)
	if err != nil {
		return err
	}

	m, err := windows.UTF16PtrFromString(msg)
	if err != nil {
		return fmt.Errorf("could not convert eventlog message to UTF16: %v: %s", err, msg)
	}

	return windows.ReportEvent(s.log, windows.EVENTLOG_INFORMATION_TYPE, categoryID,
		evlog.EventID(windows.EVENTLOG_INFORMATION_TYPE, code),
		uintptr(0),
		1, 0, &m, nil)
}

// message renders the alert in the configured format. The message that doesn't
// fit in the record is shortened. The attacker controls strings such as the
// command line and could keep the alert out of the log otherwise.
func (s *eventlog) message(alert alertsender.Alert) (string, error) {
	if s.config.Format == jsonFormat {
		return encode(alert)
	}
	// trim null characters to avoid
	// UTF16PtrFromString complaints
	msg := strings.ReplaceAll(alert.String(s.config.Verbose), "\x00", "")
	return truncate(msg, maxMessageSize), nil
}

// encode renders the alert as JSON. If the document doesn't fit in the
// record, its longest strings are cut, so it can still be parsed.
func encode(alert alertsender.Alert) (string, error) {
	b, err := json.MarshalIndent(alert, "", "  ")
	if err != nil {
		return "", err
	}
	if size(string(b)) <= maxMessageSize {
		return string(b), nil
	}
	var doc any
	dec := json.NewDecoder(bytes.NewReader(b))
	// keep the 64-bit integers intact
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return "", err
	}
	for n := maxMessageSize / 2; n > len(ellipsis) && size(string(b)) > maxMessageSize; n /= 2 {
		b, err = json.Marshal(shorten(doc, n))
		if err != nil {
			return "", err
		}
	}
	return string(b), nil
}

// shorten truncates all strings in the JSON document to n UTF-16 code units.
func shorten(doc any, n int) any {
	switch v := doc.(type) {
	case string:
		return truncate(v, n)
	case []any:
		for i := range v {
			v[i] = shorten(v[i], n)
		}
	case map[string]any:
		for k := range v {
			v[k] = shorten(v[k], n)
		}
	}
	return doc
}

// truncate shortens the string to n UTF-16 code units.
func truncate(s string, n int) string {
	if size(s) <= n {
		return s
	}
	n -= len(ellipsis)
	for i, r := range s {
		if n -= utf16.RuneLen(r); n < 0 {
			return s[:i] + ellipsis
		}
	}
	return s
}

// size returns the number of UTF-16 code units in the string.
func size(s string) int {
	var n int
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

// Shutdown deregisters the event source.
func (s *eventlog) Shutdown() error {
	if s.log != windows.InvalidHandle {
		return windows.DeregisterEventSource(s.log)
	}
	return nil
}

func (s *eventlog) Type() alertsender.Type { return alertsender.Eventlog }
func (s *eventlog) SupportsMarkdown() bool { return false }
