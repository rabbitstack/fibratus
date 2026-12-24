//go:build windows
// +build windows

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

package fs

import (
	"fmt"
	"hash/maphash"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rabbitstack/fibratus/pkg/sys"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
)

const deviceOffset = 8
const vmsmbDevice = `\Device\vmsmb`

// convCacheSize is the number of converted paths the mapper keeps. Module and
// image paths are converted every time their parameters are rendered, and each
// conversion allocates the new path. Must be a power of two.
const convCacheSize = 1024

// maxConvPathLen excludes the outlier paths from the converted paths the mapper keeps,
// so a program that keeps using long paths can't inflate the memory of the sensor.
const maxConvPathLen = 1024

// removalGrace is how long the mapping of a removed device is kept. Events
// queued or rendered after the removal still reference the device.
const removalGrace = time.Minute

// rescanBackoff spaces out the rescans that follow a volume notification. The
// mount manager assigns the drive letter after the volume interface arrives.
var rescanBackoff = []time.Duration{500 * time.Millisecond, 2 * time.Second, 5 * time.Second}

var (
	devMapper     *DevMapper
	onceDevMapper sync.Once

	// volumeNotify wakes up the watcher. The notification callback can't
	// be freed, so it is created once and shared by all registrations.
	volumeNotify         = make(chan struct{}, 1)
	volumeNotifyCallback = sync.OnceValue(func() uintptr { return windows.NewCallback(onVolumeChange) })
)

// GetDevMapper builds and returns the singleton dev mapper instance.
func GetDevMapper() *DevMapper {
	onceDevMapper.Do(func() {
		devMapper = newDevMapper()
	})
	return devMapper
}

// DevMapper converts the fully qualified file path and
// replaces the DOS device name with a drive letter.
type DevMapper struct {
	devs    atomic.Pointer[devTable]
	sysroot string

	mu   sync.Mutex // guards conv
	seed maphash.Seed
	conv [convCacheSize]convSlot

	// removed records when each retained device disappeared. Only the
	// goroutine that updates the device table touches it.
	removed map[string]time.Time

	wmu     sync.Mutex // guards watcher
	watcher *volumeWatcher
}

// devTable is the immutable snapshot of the device mappings. It is replaced
// as a whole, so the conversions read it without locking. The generation
// tells apart the cached conversions made from older snapshots.
type devTable struct {
	gen uint64
	// devs is scanned linearly, which beats hashing for the handful
	// of devices a host has
	devs []dosDevice
}

// dosDevice is the DOS device name and the drive letter it is mapped to.
type dosDevice struct{ name, drive string }

// convSlot is the device path and its conversion.
type convSlot struct {
	dev, dos string
	gen      uint64
}

// volumeWatcher is the volume notification registration and the goroutine
// that rescans the devices.
type volumeWatcher struct {
	notify sys.HCMNotification
	quit   chan struct{}
	done   chan struct{}
}

// newDevMapper creates a new instance of the DOS device replacer.
func newDevMapper() *DevMapper {
	m := &DevMapper{
		seed:    maphash.MakeSeed(),
		removed: make(map[string]time.Time),
	}
	m.devs.Store(&devTable{devs: scanDevices()})

	// resolve the SystemRoot environment variable
	m.sysroot = os.Getenv("SystemRoot")
	if m.sysroot == "" {
		m.sysroot = os.Getenv("SYSTEMROOT")
	}

	return m
}

func (m *DevMapper) Convert(path string) string {
	if path == "" || len(path) < deviceOffset {
		return path
	}

	// the device is the path or its prefix up to a backslash
	t := m.devs.Load()
	for _, d := range t.devs {
		switch {
		case path == d.name:
			return d.drive
		case len(path) > len(d.name) && path[len(d.name)] == '\\' && path[:len(d.name)] == d.name:
			return m.replacePrefix(t.gen, path, len(d.name), d.drive)
		}
	}

	if strings.IndexByte(path[deviceOffset:], '\\') < 0 {
		return path
	}

	switch {
	case strings.HasPrefix(path, vmsmbDevice+"\\"):
		// convert Windows Sandbox path to native path
		if n := strings.Index(path, "os"); n > 0 {
			return "C:" + path[n+2:]
		}
	case strings.HasPrefix(path, "\\SystemRoot"):
		// normalize paths starting with SystemRoot
		return m.replacePrefix(t.gen, path, len("\\SystemRoot"), m.sysroot)
	case strings.HasPrefix(path, "\\SYSTEMROOT"):
		// normalize paths starting with SYSTEMROOT
		return m.replacePrefix(t.gen, path, len("\\SYSTEMROOT"), m.sysroot)
	}

	return path
}

// Watch keeps the device mappings in sync with the volumes that are mounted
// or removed, e.g. USB flash drives. The notifications are delivered to this
// process only. Watching an already watched mapper is a no-op.
func (m *DevMapper) Watch() error {
	m.wmu.Lock()
	defer m.wmu.Unlock()
	if m.watcher != nil {
		return nil
	}
	notify, err := sys.RegisterDeviceInterfaceNotification(sys.GUIDDevInterfaceVolume, volumeNotifyCallback())
	if err != nil {
		return fmt.Errorf("unable to register volume notifications: %w", err)
	}
	w := &volumeWatcher{notify: notify, quit: make(chan struct{}), done: make(chan struct{})}
	m.watcher = w
	go m.watch(w)
	return nil
}

// Unwatch unregisters the volume notifications and stops the watcher. The
// device mappings stay as they were last scanned.
func (m *DevMapper) Unwatch() error {
	m.wmu.Lock()
	defer m.wmu.Unlock()
	w := m.watcher
	if w == nil {
		return nil
	}
	m.watcher = nil
	err := w.notify.Unregister()
	close(w.quit)
	<-w.done
	if err != nil {
		return fmt.Errorf("unable to unregister volume notifications: %w", err)
	}
	return nil
}

// onVolumeChange is called on a thread pool thread when a volume interface
// arrives or is removed. It only wakes up the watcher, so it never blocks.
func onVolumeChange(_, _, _, _, _ uintptr) uintptr {
	select {
	case volumeNotify <- struct{}{}:
	default:
	}
	return 0
}

// watch rescans the devices on every volume notification and keeps rescanning
// with a backoff until the drive letters settle. It also purges the removed
// devices once their grace period expires.
func (m *DevMapper) watch(w *volumeWatcher) {
	defer close(w.done)
	// the first scan catches the volumes mounted before the registration
	timer := time.NewTimer(0)
	defer timer.Stop()
	step := len(rescanBackoff)
	for {
		select {
		case <-w.quit:
			return
		case <-volumeNotify:
			step = 0
		case <-timer.C:
		}
		expiry := m.update(scanDevices(), time.Now())

		wait := time.Duration(-1)
		if step < len(rescanBackoff) {
			wait = rescanBackoff[step]
			step++
		}
		if !expiry.IsZero() {
			if d := time.Until(expiry); wait < 0 || d < wait {
				wait = max(d, 0)
			}
		}
		if wait >= 0 {
			timer.Reset(wait)
		}
	}
}

// update replaces the device table with the scanned devices. A device missing
// from the scan is retained for the removal grace period. It returns when the
// first retained device expires, or zero time if none is retained. Only one
// goroutine at a time may call it.
func (m *DevMapper) update(devs []dosDevice, now time.Time) time.Time {
	cur := m.devs.Load()
	var expiry time.Time

	for _, d := range devs {
		delete(m.removed, d.name)
		if i := indexDevice(cur.devs, d.name); i < 0 || cur.devs[i].drive != d.drive {
			log.Infof("mapped %s device to %s drive", d.name, d.drive)
		}
	}
	for _, d := range cur.devs {
		if indexDevice(devs, d.name) >= 0 {
			continue
		}
		removed, ok := m.removed[d.name]
		if !ok {
			removed = now
			m.removed[d.name] = now
			log.Infof("%s device mapped to %s drive is removed", d.name, d.drive)
		}
		if now.Sub(removed) >= removalGrace {
			delete(m.removed, d.name)
			continue
		}
		devs = append(devs, d)
		if exp := removed.Add(removalGrace); expiry.IsZero() || exp.Before(expiry) {
			expiry = exp
		}
	}

	if !slices.Equal(devs, cur.devs) {
		m.devs.Store(&devTable{gen: cur.gen + 1, devs: devs})
	}
	return expiry
}

// scanDevices queries the DOS device name of every logical drive.
func scanDevices() []dosDevice {
	drives := sys.GetLogicalDrives()
	devs := make([]dosDevice, 0, len(drives))
	for _, drive := range drives {
		device, err := sys.QueryDosDevice(drive)
		if err != nil {
			continue
		}
		devs = appendDevice(devs, device, drive)
	}
	return devs
}

// appendDevice maps the DOS device to the drive, replacing its previous mapping.
// The device is matched up to the first backslash past the \Device\ prefix, so
// the names with more backslashes, e.g. network redirectors, never match.
func appendDevice(devs []dosDevice, name, drive string) []dosDevice {
	if len(name) <= deviceOffset || strings.IndexByte(name[deviceOffset:], '\\') >= 0 {
		return devs
	}
	if i := indexDevice(devs, name); i >= 0 {
		devs[i].drive = drive
		return devs
	}
	return append(devs, dosDevice{name: name, drive: drive})
}

func indexDevice(devs []dosDevice, name string) int {
	return slices.IndexFunc(devs, func(d dosDevice) bool { return d.name == name })
}

// replacePrefix replaces the first n bytes of the path with the prefix. The
// result is served from the direct-mapped cache when the path was converted
// from the same device table generation before.
func (m *DevMapper) replacePrefix(gen uint64, path string, n int, prefix string) string {
	if len(path) > maxConvPathLen {
		return prefix + path[n:]
	}
	slot := &m.conv[maphash.String(m.seed, path)&(convCacheSize-1)]
	m.mu.Lock()
	if slot.gen == gen && slot.dev == path {
		dos := slot.dos
		m.mu.Unlock()
		return dos
	}
	m.mu.Unlock()

	dos := prefix + path[n:]
	// the path may alias a buffer the caller reuses
	dev := strings.Clone(path)
	m.mu.Lock()
	slot.dev, slot.dos, slot.gen = dev, dos, gen
	m.mu.Unlock()
	return dos
}
