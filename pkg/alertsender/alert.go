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

package alertsender

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/mitchellh/mapstructure"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/util"
)

// md converts the alert text to HTML. The text contains values the attacker picks,
// such as the command line. The parsers of the HTML, links and images are left out,
// so they show up as plain text and don't turn into live elements.
var md = goldmark.New(
	goldmark.WithParser(parser.NewParser(
		parser.WithBlockParsers(
			util.Prioritized(parser.NewSetextHeadingParser(), 100),
			util.Prioritized(parser.NewThematicBreakParser(), 200),
			util.Prioritized(parser.NewListParser(), 300),
			util.Prioritized(parser.NewListItemParser(), 400),
			util.Prioritized(parser.NewCodeBlockParser(), 500),
			util.Prioritized(parser.NewATXHeadingParser(), 600),
			util.Prioritized(parser.NewFencedCodeBlockParser(), 700),
			util.Prioritized(parser.NewBlockquoteParser(), 800),
			util.Prioritized(parser.NewParagraphParser(), 1000),
		),
		parser.WithInlineParsers(
			util.Prioritized(parser.NewCodeSpanParser(), 100),
			util.Prioritized(parser.NewEmphasisParser(), 500),
		),
	)),
	goldmark.WithExtensions(extension.Table, extension.Strikethrough, extension.TaskList),
)

// Severity is the type alias for alert's severity level.
type Severity uint8

const (
	// Normal designates alert's normal level
	Normal Severity = iota
	// Medium designates alert's medium level
	Medium
	// High designates alert's high level
	High
	// Critical designates alert's critical level
	Critical
)

// String returns severity human-friendly name.
func (s Severity) String() string {
	switch s {
	case Normal:
		return "low"
	case Medium:
		return "medium"
	case High:
		return "high"
	case Critical:
		return "critical"
	default:
		return "unknown"
	}
}

// StringToSeverityDecodeHook converts severity string to integer.
func StringToSeverityDecodeHook() mapstructure.DecodeHookFuncType {
	return func(
		from reflect.Type,
		to reflect.Type,
		data any,
	) (any, error) {
		if from.Kind() != reflect.String {
			return data, nil
		}

		if to != reflect.TypeOf(Severity(0)) {
			return data, nil
		}

		return ParseSeverityFromString(data.(string)), nil
	}
}

// ParseSeverityFromString parses the severity from the string representation.
func ParseSeverityFromString(sever string) Severity {
	switch sever {
	case "normal", "Normal", "NORMAL", "low", "LOW":
		return Normal
	case "medium", "Medium", "MEDIUM":
		return Medium
	case "high", "High", "HIGH":
		return High
	case "critical", "Critical", "CRITICAL":
		return Critical
	default:
		return Normal
	}
}

// Alert encapsulates the state of an alert.
type Alert struct {
	// ID identifies the alert. Note that the ID may not be unique
	// for every distinct instance of the generated alert. For runtime
	// rules, the alert id equals to the rule identifier.
	ID string
	// Title is the short title that summarizes the purpose of the alert.
	Title string
	// Text is the longer textual content that further explains what this alert is about.
	Text string
	// Tags contains a sequence of tags for categorizing the alerts.
	Tags []string
	// Labels is an arbitrary collection of key-value pairs.
	Labels map[string]string
	// Description represents a longer explanation of the alert. It is
	// typically a description of adversary tactics, techniques or any
	// information valuable to the analyst.
	Description string
	// Severity determines the severity of this alert.
	Severity Severity
	// Events contains a list of events that trigger the alert.
	Events []*event.Event
}

// String returns the alert string representation. If verbose
// argument is set to true, the event summary is included in
// the alert.
func (a Alert) String(verbose bool) string {
	if verbose {
		var b strings.Builder
		switch len(a.Events) {
		case 0:
		case 1:
			b.WriteString("System event involved in this alert:\n\n")
		default:
			b.WriteString("System events involved in this alert:\n\n")
		}
		for n, evt := range a.Events {
			fmt.Fprintf(&b, "\tEvent #%d:\n", n+1)
			b.WriteString(strings.TrimSuffix(evt.StringShort(), "\t"))
		}
		if a.Text == "" {
			return fmt.Sprintf("%s\n\nSeverity: %s\n\n%s", a.Title, a.Severity, b.String())
		}
		return fmt.Sprintf("%s\n\n%s\n\nSeverity: %s\n\n%s", a.Title, a.Text, a.Severity, b.String())
	}

	if a.Text == "" {
		return a.Title
	}
	return fmt.Sprintf("%s\n\n%s", a.Title, a.Text)
}

// MDToHTML converts alert's text Markdown elements to HTML blocks.
// The result is safe to embed in the HTML document.
func (a *Alert) MDToHTML() error {
	var w bytes.Buffer
	err := md.Convert([]byte(a.Text), &w)
	if err != nil {
		return err
	}
	a.Text = w.String()
	return nil
}

type alertJSON struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Severity    string            `json:"severity"`
	Text        string            `json:"text,omitempty"`
	Description string            `json:"description"`
	Labels      map[string]string `json:"labels,omitempty"`
	Events      []alertJSONEvent  `json:"events"`
}

type alertJSONEvent struct {
	Name      string         `json:"name"`
	Category  string         `json:"category"`
	Timestamp time.Time      `json:"timestamp"`
	Params    map[string]any `json:"params"`
	Callstack []string       `json:"callstack,omitempty"`
	Proc      *alertProcess  `json:"proc,omitempty"`
}

// MarshalJSON encodes the alert to JSON format.
func (a Alert) MarshalJSON() ([]byte, error) {
	msg := alertJSON{
		ID:          a.ID,
		Title:       a.Title,
		Severity:    a.Severity.String(),
		Text:        a.Text,
		Description: a.Description,
		Labels:      a.Labels,
		Events:      make([]alertJSONEvent, 0, len(a.Events)),
	}

	for _, e := range a.Events {
		evt := alertJSONEvent{
			Name:      e.Name(),
			Category:  e.Category().String(),
			Timestamp: e.Time(),
			Params:    make(map[string]any),
			Callstack: alertCallstack(e),
			Proc:      newAlertProcess(e),
		}

		for _, param := range e.Params.WithoutNulls() {
			typ := param.Type()
			if typ == params.Bool || typ == params.PID ||
				typ == params.TID || typ == params.Port || param.IsNumber() {
				evt.Params[param.Name()] = nativeValue(param.Value)
			} else {
				evt.Params[param.Name()] = param.String()
			}
		}

		msg.Events = append(msg.Events, evt)
	}

	return json.Marshal(msg)
}

// NewAlert builds a new alert.
func NewAlert(title, text string, tags []string, severity Severity) Alert {
	return Alert{Title: title, Text: text, Tags: tags, Severity: severity}
}

// NewAlertWithEvents builds a new alert with associated events.
func NewAlertWithEvents(title, text string, tags []string, severity Severity, evts []*event.Event) Alert {
	return Alert{Title: title, Text: text, Tags: tags, Severity: severity, Events: evts}
}

// Option customizes the optional attributes of the alert.
type Option func(*Alert)

// WithSeverity sets the alert severity.
func WithSeverity(severity Severity) Option {
	return func(a *Alert) { a.Severity = severity }
}

// WithTags sets the alert tags.
func WithTags(tags []string) Option {
	return func(a *Alert) { a.Tags = tags }
}

// WithLabels sets the alert labels.
func WithLabels(labels map[string]string) Option {
	return func(a *Alert) { a.Labels = labels }
}

// WithDescription sets the alert description.
func WithDescription(description string) Option {
	return func(a *Alert) { a.Description = description }
}

// WithEvents sets the events that triggered the alert.
func WithEvents(evts []*event.Event) Option {
	return func(a *Alert) { a.Events = evts }
}

// NewAlertWithOps builds a new alert from the mandatory title, text and
// identifier. The remaining attributes are set via options.
func NewAlertWithOps(title, text, id string, opts ...Option) Alert {
	a := Alert{ID: id, Title: title, Text: text}
	for _, opt := range opts {
		opt(&a)
	}
	return a
}

// nativeValue converts the tagged union to the native Go value
// that is suitable for the JSON encoding.
func nativeValue(v params.Value) any {
	switch v.Kind() {
	case params.KindUint:
		return v.Uint64()
	case params.KindInt:
		return v.Int64()
	case params.KindBool:
		return v.Bool()
	case params.KindFloat:
		return v.Float64()
	default:
		return nil
	}
}
