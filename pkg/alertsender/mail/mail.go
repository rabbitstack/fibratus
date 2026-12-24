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

package mail

import (
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"gopkg.in/gomail.v2"
)

// sendTimeout bounds the time to hand over the mail to the server.
const sendTimeout = 30 * time.Second

type mail struct {
	dialer  *gomail.Dialer
	c       Config
	timeout time.Duration
	busy    chan struct{} // held while the mail is being sent
}

func init() {
	alertsender.Register(alertsender.Mail, makeSender)
}

// makeSender constructs a new instance of the email alert sender.
func makeSender(config alertsender.Config) (alertsender.Sender, error) {
	c, ok := config.Sender.(Config)
	if !ok {
		return nil, alertsender.ErrInvalidConfig(alertsender.Mail)
	}
	dialer := gomail.NewDialer(c.Host, c.Port, c.User, c.Pass)
	return &mail{dialer: dialer, c: c, timeout: sendTimeout, busy: make(chan struct{}, 1)}, nil
}

// Send delivers the alert to the mail server. The mail library waits forever for a
// server that stops responding, so the mail is sent from another goroutine. There
// is at most one such goroutine, since the next mail has to wait until it's done.
func (s mail) Send(alert alertsender.Alert) error {
	msg, err := s.composeMessage(s.c.From, s.c.To, alert)
	if err != nil {
		return err
	}
	timeout := time.After(s.timeout)
	select {
	case s.busy <- struct{}{}:
	case <-timeout:
		return s.timeoutError()
	}
	sent := make(chan error, 1)
	go func() {
		defer func() { <-s.busy }()
		sent <- s.dialer.DialAndSend(msg)
	}()
	select {
	case err := <-sent:
		return err
	case <-timeout:
		return s.timeoutError()
	}
}

func (s mail) timeoutError() error {
	return fmt.Errorf("mail server %s:%d did not respond in %s", s.c.Host, s.c.Port, s.timeout)
}

func (s mail) Type() alertsender.Type { return alertsender.Mail }
func (s mail) Shutdown() error        { return nil }
func (s mail) SupportsMarkdown() bool { return true }

func (s mail) composeMessage(from string, to []string, alert alertsender.Alert) (*gomail.Message, error) {
	msg := gomail.NewMessage()
	msg.SetHeader("From", from)
	msg.SetHeader("To", to...)
	msg.SetHeader("Subject", alert.Title)

	body := alert.Text

	var err error
	switch {
	case s.c.UseTemplate:
		body, err = renderHTMLTemplate(alert)
	case strings.Contains(strings.ToLower(s.c.ContentType), "html"):
		body = html.EscapeString(body)
	}
	if err != nil {
		return nil, err
	}

	msg.SetBody(s.c.ContentType, body)

	return msg, nil
}
