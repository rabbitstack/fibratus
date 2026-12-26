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

// Package kernel recognizes the running kernel and tells what it is capable of.
// Distributions backport features without changing the version, so the presence
// of a feature is always probed. The version and the distribution are meant for
// logs and error messages.
package kernel

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// initialPIDNamespace is the inode number the kernel reserves for the PID
// namespace it boots with.
const initialPIDNamespace = 0xeffffffc

// InInitialPIDNamespace reports whether the current process runs in the initial PID
// namespace. In there, processes know each other by the identifiers the kernel uses.
func InInitialPIDNamespace() bool {
	var ns unix.Stat_t
	return unix.Stat("/proc/self/ns/pid", &ns) == nil && ns.Ino == initialPIDNamespace
}

// Version is the upstream version a kernel is based on.
type Version struct {
	Major, Minor, Patch int
}

// ParseVersion extracts the version from a kernel release. Distributions append
// their own identifiers to the release, as in 5.14.0-503.11.1.el9_5.x86_64, and
// some of them leave out the patch level.
func ParseVersion(release string) (Version, error) {
	numeric := release
	if i := strings.IndexFunc(release, func(r rune) bool { return r != '.' && (r < '0' || r > '9') }); i >= 0 {
		numeric = release[:i]
	}
	var v Version
	for i, s := range strings.Split(numeric, ".") {
		n, err := strconv.Atoi(s)
		if err != nil {
			return Version{}, fmt.Errorf("malformed kernel release %q", release)
		}
		switch i {
		case 0:
			v.Major = n
		case 1:
			v.Minor = n
		case 2:
			v.Patch = n
		}
	}
	return v, nil
}

// Compare returns a negative number if the version is older than the other one,
// a positive number if it is newer, and zero if they are equal.
func (v Version) Compare(other Version) int {
	return cmp.Or(
		cmp.Compare(v.Major, other.Major),
		cmp.Compare(v.Minor, other.Minor),
		cmp.Compare(v.Patch, other.Patch),
	)
}

// String returns the version in the major.minor.patch form.
func (v Version) String() string { return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch) }

// Distro identifies the distribution, as described by the os-release file.
type Distro struct {
	// ID is the identifier, such as ubuntu, rhel or amzn.
	ID string
	// Like lists the identifiers of the distributions it derives from.
	Like []string
	// VersionID is the version, such as 24.04. Rolling releases don't have one.
	VersionID string
	// Name is the name for display. It includes the version.
	Name string
}

// Is reports whether the distribution goes by the identifier or derives from the
// distribution that does. For example, Rocky Linux is also rhel and fedora.
func (d Distro) Is(id string) bool { return d.ID == id || slices.Contains(d.Like, id) }

// parseDistro reads the KEY=value lines of the os-release file.
func parseDistro(r io.Reader) Distro {
	var d Distro
	s := bufio.NewScanner(r)
	for s.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(s.Text()), "=")
		if !ok {
			continue
		}
		value = strings.Trim(value, `"'`)
		switch key {
		case "ID":
			d.ID = value
		case "ID_LIKE":
			d.Like = strings.Fields(value)
		case "VERSION_ID":
			d.VersionID = value
		case "PRETTY_NAME":
			d.Name = value
		}
	}
	return d
}

// Kernel describes the running kernel.
type Kernel struct {
	// Release is the full release, including the additions of the distribution.
	Release string
	// Version is the version the release starts with.
	Version Version
	// Distro is the distribution. It is empty if it can't be determined.
	Distro Distro
}

// String returns the release followed by the name of the distribution.
func (k Kernel) String() string {
	if k.Distro.Name == "" {
		return k.Release
	}
	return k.Release + " (" + k.Distro.Name + ")"
}

// Host returns the running kernel. It is only inspected on the first call.
var Host = sync.OnceValue(func() Kernel {
	k := Kernel{Release: "unknown"}
	var uts unix.Utsname
	if err := unix.Uname(&uts); err == nil {
		k.Release = unix.ByteSliceToString(uts.Release[:])
		k.Version, _ = ParseVersion(k.Release)
	}
	for _, path := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		k.Distro = parseDistro(f)
		_ = f.Close()
		break
	}
	return k
})
