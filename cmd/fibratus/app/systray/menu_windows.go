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

package systray

import (
	"os"
	"time"

	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
)

const (
	docsURL  = "https://docs.fibratus.io"
	aboutURL = "https://fibratus.io"
)

// Command ids of the context menu items.
const (
	idNotifications uintptr = iota + 1
	idSevCritical
	idSevHigh
	idSevMedium
	idSevAll
	idOpenLogs
	idOpenDocs
	idAbout
)

// severityItems are the choices of the minimum severity submenu, from the narrowest to the widest.
var severityItems = [...]struct {
	id    uintptr
	label string
	sev   alertsender.Severity
}{
	{idSevCritical, "Critical", alertsender.Critical},
	{idSevHigh, "High+", alertsender.High},
	{idSevMedium, "Medium+", alertsender.Medium},
	{idSevAll, "All", alertsender.Normal},
}

// showMenu pops up the context menu at the cursor position and runs the chosen command.
// The menu is built from scratch on each click, so the labels always reflect the state.
// It has to be called on the UI thread, and blocks until the menu is dismissed.
func (t *tray) showMenu() {
	menu, err := t.buildMenu()
	if err != nil {
		logrus.Errorf("unable to build the systray menu: %v", err)
		return
	}
	// destroying the menu destroys the submenus attached to it
	defer menu.Destroy()

	var pt sys.Point
	if err := sys.GetCursorPos(&pt); err != nil {
		logrus.Warnf("unable to get the cursor position: %v", err)
		return
	}

	// Without the foreground window, the menu would stay on
	// the screen when the user clicks somewhere else
	sys.SetForegroundWindow(t.window)
	id := sys.TrackPopupMenuEx(menu, sys.TpmRightButton|sys.TpmBottomAlign|sys.TpmReturnCmd, pt.X, pt.Y, t.window, 0)
	_ = sys.PostMessage(t.window, sys.WmNull, 0, 0)

	t.exec(uintptr(id))
}

func (t *tray) buildMenu() (sys.Hmenu, error) {
	menu, err := sys.CreatePopupMenu()
	if err != nil {
		return 0, err
	}

	var failed error
	add := func(menu sys.Hmenu, flags uint32, id uintptr, text string) {
		var item *uint16
		if text != "" {
			var err error
			if item, err = windows.UTF16PtrFromString(text); err != nil {
				failed = err
				return
			}
		}
		if err := sys.AppendMenu(menu, flags, id, item); err != nil {
			failed = err
		}
	}

	sevMenu, err := sys.CreatePopupMenu()
	if err != nil {
		menu.Destroy()
		return 0, err
	}
	notifMenu, err := sys.CreatePopupMenu()
	if err != nil {
		sevMenu.Destroy()
		menu.Destroy()
		return 0, err
	}

	minSev := t.state.MinSeverity()
	var checked uint32
	for _, it := range severityItems {
		add(sevMenu, sys.MfString, it.id, it.label)
		if it.sev == minSev {
			checked = uint32(it.id)
		}
	}
	if err := sys.CheckMenuRadioItem(sevMenu, uint32(idSevCritical), uint32(idSevAll), checked, sys.MfByCommand); err != nil {
		logrus.Warnf("unable to mark the minimum severity: %v", err)
	}

	onFlags := uint32(sys.MfString)
	if t.state.Notifications() {
		onFlags |= sys.MfChecked
	}
	add(notifMenu, onFlags, idNotifications, "On")
	add(notifMenu, sys.MfPopup, uintptr(sevMenu), "Minimum severity")

	// there is nothing to open if the folder doesn't exist
	logsFlags := uint32(sys.MfString)
	if _, err := os.Stat(t.logsDir); t.logsDir == "" || err != nil {
		logsFlags |= sys.MfGrayed
	}

	add(menu, sys.MfString|sys.MfGrayed, 0, t.state.StatusLabel(time.Now()))
	add(menu, sys.MfString|sys.MfGrayed, 0, t.state.ThreatsLabel())
	add(menu, sys.MfSeparator, 0, "")
	add(menu, sys.MfPopup, uintptr(notifMenu), "Notifications")
	add(menu, sys.MfSeparator, 0, "")
	add(menu, logsFlags, idOpenLogs, "Open logs directory")
	add(menu, sys.MfString, idOpenDocs, "Open documentation")
	add(menu, sys.MfSeparator, 0, "")
	add(menu, sys.MfString, idAbout, "About Fibratus")

	if failed != nil {
		menu.Destroy()
		return 0, failed
	}
	return menu, nil
}

// exec runs the command of the selected menu item. A dismissed menu returns zero.
func (t *tray) exec(id uintptr) {
	switch id {
	case idNotifications:
		on := !t.state.Notifications()
		if err := t.state.SetNotifications(on); err != nil {
			logrus.Warnf("unable to save the notifications choice: %v", err)
		}
	case idSevCritical, idSevHigh, idSevMedium, idSevAll:
		for _, it := range severityItems {
			if it.id != id {
				continue
			}
			if err := t.state.SetMinSeverity(it.sev); err != nil {
				logrus.Warnf("unable to save the minimum severity: %v", err)
			}
		}
	case idOpenLogs:
		t.open(t.logsDir)
	case idOpenDocs:
		t.open(docsURL)
	case idAbout:
		t.open(aboutURL)
	}
}

func (t *tray) open(target string) {
	if target == "" {
		return
	}
	if err := sys.ShellExecute(target); err != nil {
		logrus.Warn(err)
	}
}
