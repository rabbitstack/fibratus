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
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseUsers(t *testing.T) {
	users, err := parseUsers(strings.NewReader(`root:x:0:0:root:/root:/bin/bash
toor:x:0:0:the first one counts:/root:/bin/sh
# a comment
daemon:*:1:1::/:/usr/sbin/nologin

:x:2:2:nameless:/:
negative:x:-1:1:::
bogus:x:abc:1:::
short:x:3
nobody:x:65534:65534:nobody:/:
huge:x:4294967296:1:::
+::::::
max:x:4294967295:1:::`))
	require.NoError(t, err)
	assert.Equal(t, map[uint32]string{0: "root", 1: "daemon", 65534: "nobody", 4294967295: "max"}, users)
}

// The size of an entry must not affect the others.
func TestParseLongUsers(t *testing.T) {
	var entries strings.Builder
	want := make(map[uint32]string)
	for i, size := range []int{0, maxUserEntry - 20, maxUserEntry, 2 * maxUserEntry, bufio.MaxScanTokenSize, 1 << 20} {
		uid := uint32(i)
		want[uid] = fmt.Sprintf("user%d", uid)
		fmt.Fprintf(&entries, "%s:x:%d:0:%s:/:\n", want[uid], uid, strings.Repeat("c", size))
	}
	fmt.Fprintf(&entries, "%s:x:100:0:::\nlast:x:101:0:::", strings.Repeat("n", maxUserEntry))
	want[101] = "last"

	users, err := parseUsers(strings.NewReader(entries.String()))
	require.NoError(t, err)
	assert.Equal(t, want, users)
}

func TestParseUsersReportsErrors(t *testing.T) {
	entries := strings.NewReader("root:x:0:0:" + strings.Repeat("c", 2*maxUserEntry))
	_, err := parseUsers(io.MultiReader(entries, iotest.ErrReader(io.ErrUnexpectedEOF)))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

func TestUserResolver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd")
	store := func(content string, modified time.Time) {
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
		require.NoError(t, os.Chtimes(path, modified, modified))
	}
	r := &UserResolver{path: path}
	assert.Empty(t, r.GetUser(1000), "the database is missing")

	// elapse makes the last check look older than it is
	elapse := func(d time.Duration) { r.refreshed = time.Now().Add(-d) }
	store("alice:x:1000:1000:::\n", time.Unix(1, 0))
	assert.Empty(t, r.GetUser(1000), "the database isn't checked on every lookup")
	elapse(unknownUserInterval)
	assert.Equal(t, "alice", r.GetUser(1000))

	store("carol:x:1000:1000:::\n", time.Unix(2, 0))
	elapse(unknownUserInterval)
	assert.Equal(t, "alice", r.GetUser(1000), "there is no hurry if the user is known")
	elapse(userRefreshInterval)
	assert.Equal(t, "carol", r.GetUser(1000))

	store("dave:x:1000:1000:::\n", time.Unix(3, 0))
	elapse(unknownUserInterval)
	assert.Empty(t, r.GetUser(1001))
	assert.Equal(t, "dave", r.GetUser(1000), "the lookup of the other user has refreshed them all")

	// the last known accounts are better than none
	require.NoError(t, os.Remove(path))
	elapse(userRefreshInterval)
	assert.Equal(t, "dave", r.GetUser(1000))
}

func TestUserResolverReadsSystemAccounts(t *testing.T) {
	assert.Equal(t, "root", NewUserResolver().GetUser(0))
}

func FuzzParseUsers(f *testing.F) {
	f.Add("root:x:0:0:root:/root:/bin/bash\n")
	f.Add("a:::\n:b:1:\r\n\x00:\x00:4294967295:\x00")
	f.Fuzz(func(t *testing.T, content string) {
		users, err := parseUsers(io.LimitReader(strings.NewReader(content), 1<<16))
		if err != nil {
			return
		}
		for uid, name := range users {
			if name == "" || strings.ContainsAny(name, ":\n") {
				t.Errorf("user %d has the malformed name %q", uid, name)
			}
		}
	})
}
