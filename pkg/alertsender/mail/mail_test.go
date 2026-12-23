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
	"bufio"
	"bytes"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serveSMTP accepts a single mail and returns its lines.
func serveSMTP(conn net.Conn) []string {
	defer conn.Close()
	var (
		mail []string
		data bool
	)
	fmt.Fprint(conn, "220 localhost\r\n")
	for sc := bufio.NewScanner(conn); sc.Scan(); {
		line := sc.Text()
		switch {
		case data && line == ".":
			data = false
			fmt.Fprint(conn, "250 OK\r\n")
		case data:
			mail = append(mail, line)
		case line == "DATA":
			data = true
			fmt.Fprint(conn, "354 Go ahead\r\n")
		case line == "QUIT":
			fmt.Fprint(conn, "221 Bye\r\n")
			return mail
		case strings.HasPrefix(line, "EHLO"):
			fmt.Fprint(conn, "250 localhost\r\n")
		default:
			fmt.Fprint(conn, "250 OK\r\n")
		}
	}
	return mail
}

func TestSendStalledServer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	conns := make(chan net.Conn, 8)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			conns <- conn
		}
	}()

	s, err := makeSender(alertsender.Config{Type: alertsender.Mail, Sender: Config{
		Host:        "127.0.0.1",
		Port:        l.Addr().(*net.TCPAddr).Port,
		From:        "fibratus@example.com",
		To:          []string{"soc@example.com"},
		ContentType: "text/plain",
	}})
	require.NoError(t, err)
	sender := s.(*mail)
	require.Equal(t, sendTimeout, sender.timeout)
	sender.timeout = 50 * time.Millisecond

	// the server accepts the connection, but it never sends
	// the greeting. The next mail doesn't open another connection
	alert := alertsender.NewAlert("Suspicious script", "text", nil, alertsender.High)
	for range 3 {
		require.ErrorContains(t, sender.Send(alert), "did not respond")
	}
	require.Len(t, conns, 1)

	// the mails are delivered again once the stalled connection is gone
	(<-conns).Close()
	sender.timeout = 5 * time.Second
	mails := make(chan []string, 1)
	go func() { mails <- serveSMTP(<-conns) }()
	require.NoError(t, sender.Send(alert))
	assert.Contains(t, <-mails, "Subject: Suspicious script")
}

func TestComposeMessageWithoutTemplate(t *testing.T) {
	const text = `cmd.exe spawned <a href="http://attacker.test">Sign in</a>`
	for contentType, want := range map[string]string{
		"text/plain": text,
		"text/html":  "cmd.exe spawned &lt;a href=&#34;http://attacker.test&#34;&gt;Sign in&lt;/a&gt;",
	} {
		t.Run(contentType, func(t *testing.T) {
			s := mail{c: Config{ContentType: contentType}}
			msg, err := s.composeMessage("fibratus@example.com", nil, alertsender.NewAlert("Suspicious script", text, nil, alertsender.High))
			require.NoError(t, err)

			var b bytes.Buffer
			_, err = msg.WriteTo(&b)
			require.NoError(t, err)
			_, body, _ := strings.Cut(b.String(), "\r\n\r\n")
			decoded, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
			require.NoError(t, err)
			assert.Equal(t, want, string(decoded))
		})
	}
}
