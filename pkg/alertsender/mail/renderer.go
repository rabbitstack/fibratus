/*
 * Copyright 2021-2022 by Nedim Sabic Sabic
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

package mail

import (
	"bytes"
	"html/template"
	"regexp"
	"strings"
	"time"

	"github.com/Masterminds/sprig/v3"
	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/util/hostname"
	"github.com/rabbitstack/fibratus/pkg/util/version"
)

// codeTag is the opening code tag with the inlined CSS.
const codeTag = "<code style='border-radius: 5px; color: #404243; font-size: .8rem; margin: 0 2px; padding: 3px 5px; line-height: 1.7rem; white-space: pre-wrap; font-weight: 600; font-family: Consolas, Roboto, monaco, monospace; background-color: #e1e3e4;'>"

// outlookStyle is the CSS for Outlook. The template engine
// removes the comments, so it can't be part of the template.
const outlookStyle template.HTML = `<!--[if (gte mso 9)|(IE)]>
    <style type="text/css">
        table {border-collapse: collapse;}
    </style>
  <![endif]-->`

var spaces = regexp.MustCompile(`\s+`)

// renderHTMLTemplate produces HTML template for the alert.
// This function generates inlined CSS to maximize the compatibility
// across email clients. The values of the alert are escaped, since
// the attacker controls many of them.
func renderHTMLTemplate(alert alertsender.Alert) (string, error) {
	data := struct {
		Alert       alertsender.Alert
		TriggeredAt time.Time
		Hostname    string
		Version     string
	}{
		alert,
		time.Now(),
		hostname.Get(),
		version.Get(),
	}

	if err := data.Alert.MDToHTML(); err != nil {
		return "", err
	}
	funcmap := sprig.FuncMap()

	// redefine hasKey to work on string map values
	funcmap["hasKey"] = func(m map[string]string, key string) bool {
		if _, ok := m[key]; ok {
			return true
		}
		return false
	}
	funcmap["outlookStyle"] = func() template.HTML { return outlookStyle }
	funcmap["renderText"] = renderText
	funcmap["renderSummary"] = renderSummary
	tmpl, err := template.New("alert").Funcs(funcmap).Parse(htmlTemplate)
	if err != nil {
		return "", err
	}

	var bb bytes.Buffer
	if err := tmpl.Execute(&bb, data); err != nil {
		return "", err
	}
	return bb.String(), nil
}

// renderText styles the alert text that is already converted to HTML.
func renderText(text string) template.HTML {
	text = strings.ReplaceAll(text, "<code>", codeTag)
	return template.HTML(spaces.ReplaceAllString(text, " "))
}

// renderSummary styles the event summary. The summary highlights the
// values with the code tags, but it doesn't escape them.
func renderSummary(summary string) template.HTML {
	summary = template.HTMLEscapeString(summary)
	return template.HTML(strings.NewReplacer("&lt;code&gt;", codeTag, "&lt;/code&gt;", "</code>").Replace(summary))
}
