//go:build linux

/*
 * Copyright 2026 by Nedim Sabic Sabic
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

package ps

import (
	"bufio"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	// userDatabase lists the local accounts.
	userDatabase = "/etc/passwd"
	// userRefreshInterval is how often the user database is checked for changes.
	userRefreshInterval = 10 * time.Second
	// unknownUserInterval takes its place when a user is unknown, because the account may
	// have just been created.
	unknownUserInterval = time.Second
	// maxUserEntry is how much is read of an account. The comment and what follows it are
	// of no interest.
	maxUserEntry = 4096
	// maxUsers bounds the number of accounts kept in memory.
	maxUsers = 1 << 16
)

// UserResolver converts user identifiers to account names. It only knows the local
// accounts. The C library also finds the ones of directory services, but it may
// wait for the network to do so. The resolver is not safe for concurrent use.
type UserResolver struct {
	path      string
	users     map[uint32]string
	modified  time.Time
	size      int64
	refreshed time.Time
	failing   bool
}

// NewUserResolver creates a new user resolver.
func NewUserResolver() *UserResolver { return &UserResolver{path: userDatabase} }

// GetUser returns the name of the account with the given identifier, or an empty
// string if there is none.
func (r *UserResolver) GetUser(uid uint32) string {
	name, ok := r.users[uid]
	interval := userRefreshInterval
	if !ok {
		interval = unknownUserInterval
	}
	now := time.Now()
	if now.Sub(r.refreshed) < interval {
		return name
	}
	r.refreshed = now
	err := r.refresh()
	if err != nil && !r.failing {
		log.Warnf("unable to read user accounts: %v", err)
	}
	r.failing = err != nil
	return r.users[uid]
}

// refresh reads the accounts if the database has changed since the last time.
func (r *UserResolver) refresh() error {
	stat, err := os.Stat(r.path)
	if err != nil {
		return err
	}
	if stat.Size() == r.size && stat.ModTime().Equal(r.modified) {
		return nil
	}
	f, err := os.Open(r.path)
	if err != nil {
		return err
	}
	defer f.Close()
	users, err := parseUsers(f)
	if err != nil {
		return err
	}
	r.users, r.size, r.modified = users, stat.Size(), stat.ModTime()
	return nil
}

// parseUsers reads the accounts, each on a line in the form
// name:password:uid:gid:comment:home:shell. If accounts share the identifier, the
// first one counts, just like for the C library.
func parseUsers(r io.Reader) (map[uint32]string, error) {
	users := make(map[uint32]string)
	br := bufio.NewReaderSize(r, maxUserEntry)
	for len(users) < maxUsers {
		line, cut, err := br.ReadLine()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		fields := strings.SplitN(string(line), ":", 4)
		for cut {
			_, cut, _ = br.ReadLine() // an error shows up again at the next entry
		}
		if len(fields) < 4 || fields[0] == "" {
			continue
		}
		uid, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			continue
		}
		if _, ok := users[uint32(uid)]; !ok {
			users[uint32(uid)] = fields[0]
		}
	}
	return users, nil
}
