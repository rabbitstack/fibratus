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

package stats

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/rabbitstack/fibratus/internal/app"
	"github.com/rabbitstack/fibratus/pkg/config"
	errs "github.com/rabbitstack/fibratus/pkg/errors"
	"github.com/rabbitstack/fibratus/pkg/util/rest"
	"github.com/spf13/cobra"
)

var Command = &cobra.Command{
	Use:   "stats",
	Short: "Show runtime stats",
	RunE:  stats,
}

// ignored are the expvar entries published by the Go runtime.
var ignored = map[string]struct{}{
	"cmdline":  {},
	"memstats": {},
}

var cfg = config.NewWithOpts(config.WithStats())

func init() {
	cfg.MustViperize(Command)
}

func stats(cmd *cobra.Command, args []string) error {
	if err := app.InitConfigAndLogger(cfg); err != nil {
		return err
	}
	c := cfg.API
	body, err := rest.Get(rest.WithTransport(c.Transport), rest.WithURI("debug/vars"))
	if err != nil {
		return errs.ErrHTTPServerUnavailable(c.Transport, err)
	}
	return render(os.Stdout, body)
}

// stat is a single leaf value of the expvar document. The parent is the
// dotted name of the object that holds the value, empty for top-level scalars.
type stat struct {
	name   string
	parent string
	value  string
}

// split returns the subsystem the stat belongs to, which is the first segment
// of its name, and the title of the section it is listed under. The section is
// empty when the value sits directly under the subsystem.
func (s stat) split() (group, section string) {
	group, _, ok := strings.Cut(s.name, ".")
	if !ok {
		return "other", ""
	}
	if after, ok := strings.CutPrefix(s.parent, group+"."); ok {
		return group, after
	}
	return group, ""
}

// render prints the expvar JSON document grouped by subsystem, which is the
// first segment of the variable name. Values held by a nested object are
// listed in a titled section within the subsystem. The document is not bound
// to a schema, so added or removed variables show up without any code changes.
func render(w io.Writer, body []byte) error {
	var vars map[string]json.RawMessage
	if err := json.Unmarshal(body, &vars); err != nil {
		return fmt.Errorf("unable to decode stats: %w", err)
	}
	for name := range ignored {
		delete(vars, name)
	}

	var stats []stat
	flatten(&stats, "", "", vars)
	// Plain values come first in a subsystem, followed by the sections.
	slices.SortStableFunc(stats, func(a, b stat) int {
		ga, sa := a.split()
		gb, sb := b.split()
		return cmp.Or(
			strings.Compare(ga, gb),
			cmp.Compare(btoi(sa != ""), btoi(sb != "")),
			strings.Compare(a.name, b.name),
		)
	})

	tw := tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
	var group, section string
	for i, s := range stats {
		g, sec := s.split()
		if i == 0 || g != group {
			if i > 0 {
				fmt.Fprintln(tw)
			}
			fmt.Fprintln(tw, strings.ToUpper(g))
			group, section = g, ""
		}
		if sec != section {
			fmt.Fprintf(tw, "  %s\n", sec)
			section = sec
		}
		indent, key := "  ", strings.TrimPrefix(s.name, group+".")
		if sec != "" {
			indent, key = "    ", strings.TrimPrefix(s.name, s.parent+".")
		}
		fmt.Fprintf(tw, "%s%s\t%s\n", indent, key, s.value)
	}
	return tw.Flush()
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// flatten appends one stat per leaf value. Nested objects are expanded into
// dotted names and remember the object that holds each value.
func flatten(stats *[]stat, prefix, parent string, vars map[string]json.RawMessage) {
	for k, raw := range vars {
		name := prefix + k
		raw = bytes.TrimSpace(raw)
		if len(raw) > 0 && raw[0] == '{' {
			var msg map[string]json.RawMessage
			if err := json.Unmarshal(raw, &msg); err == nil {
				if len(msg) == 0 {
					*stats = append(*stats, stat{name, parent, "{}"})
					continue
				}
				flatten(stats, name+".", name, msg)
				continue
			}
		}
		*stats = append(*stats, stat{name, parent, strings.Trim(string(raw), `"`)})
	}
}
