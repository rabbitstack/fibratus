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

package kernel

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
)

// Cgroup is a control group that programs can attach to. They observe the sockets of all
// processes in the group and its descendants.
type Cgroup struct {
	// Path is the directory of the group.
	Path string
	// IsRoot tells that all processes of the host are part of the group. That is not the
	// case if the sensor runs in a container and can only access its own group.
	IsRoot bool
}

// TopCgroup returns the control group closest to the root of the hierarchy that the
// sensor can access. It fails if programs can't be attached to it.
func TopCgroup() (Cgroup, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return Cgroup{}, err
	}
	defer f.Close()
	path, err := topCgroup(f)
	if err != nil {
		return Cgroup{}, err
	}
	if err := attachToCgroup(path); err != nil {
		return Cgroup{}, fmt.Errorf("attaching programs to %s requires CAP_NET_ADMIN and CONFIG_CGROUP_BPF: %w", path, err)
	}
	// the root of the hierarchy is the only group without the file
	_, err = os.Stat(filepath.Join(path, "cgroup.type"))
	return Cgroup{Path: path, IsRoot: errors.Is(err, os.ErrNotExist)}, nil
}

// attachToCgroup attaches a program that lets all packets pass, only to detach it again.
// Loading the program would not tell, because that takes fewer privileges.
func attachToCgroup(path string) error {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:         ebpf.CGroupSKB,
		AttachType:   ebpf.AttachCGroupInetEgress,
		License:      "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 1), asm.Return()},
	})
	if err != nil {
		return err
	}
	defer prog.Close()
	l, err := link.AttachCgroup(link.CgroupOptions{Path: path, Attach: ebpf.AttachCGroupInetEgress, Program: prog})
	if err != nil {
		return err
	}
	return l.Close()
}

// topCgroup picks the mount point from the contents of the mountinfo file.
func topCgroup(mountinfo io.Reader) (string, error) {
	var (
		path string
		top  int
	)
	s := bufio.NewScanner(mountinfo)
	for s.Scan() {
		mount, fs, _ := strings.Cut(s.Text(), " - ")
		fields := strings.Fields(mount)
		if len(fields) < 5 || !strings.HasPrefix(fs, "cgroup2 ") {
			continue
		}
		if level := cgroupLevel(fields[3]); path == "" || level < top {
			path, top = unescapeMount(fields[4]), level
		}
	}
	if err := s.Err(); err != nil {
		return "", fmt.Errorf("reading mounts: %w", err)
	}
	if path == "" {
		return "", errors.New("the unified control group hierarchy is not mounted")
	}
	return path, nil
}

// cgroupLevel tells how far a mounted group is below the one the namespace starts with.
// The levels above are negative. They come into sight if a container is given access to
// the hierarchy of the host.
func cgroupLevel(root string) int {
	if root == "/" {
		return 0
	}
	names := strings.Split(root[1:], "/")
	if slices.ContainsFunc(names, func(name string) bool { return name != ".." }) {
		return len(names)
	}
	return -len(names)
}

var mountEscapes = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

// unescapeMount restores the characters that would break the format of mountinfo.
func unescapeMount(path string) string { return mountEscapes.Replace(path) }
