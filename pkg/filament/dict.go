//go:build filament && windows
// +build filament,windows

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

package filament

import (
	"errors"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/filament/cpython"
	"github.com/rabbitstack/fibratus/pkg/util/hostname"
)

var (
	num        = cpython.PyUnicodeFromString("num")
	pid        = cpython.PyUnicodeFromString("pid")
	ppid       = cpython.PyUnicodeFromString("ppid")
	cwd        = cpython.PyUnicodeFromString("cwd")
	exec       = cpython.PyUnicodeFromString("exe")
	cmdline    = cpython.PyUnicodeFromString("cmdline")
	sid        = cpython.PyUnicodeFromString("sid")
	tid        = cpython.PyUnicodeFromString("tid")
	cpu        = cpython.PyUnicodeFromString("cpu")
	name       = cpython.PyUnicodeFromString("name")
	cat        = cpython.PyUnicodeFromString("category")
	desc       = cpython.PyUnicodeFromString("description")
	host       = cpython.PyUnicodeFromString("host")
	ts         = cpython.PyUnicodeFromString("timestamp")
	parameters = cpython.PyUnicodeFromString("params")

	errDictAllocate = errors.New("couldn't allocate a new dict")
)

// newEventDict constructs a Python dictionary object from event structure. This dictionary object is
// passed to the event dispatching function in the filament.
func newEventDict(evt *event.Event) (*cpython.Dict, error) {
	dict := cpython.NewDict()
	if dict.IsNull() {
		return nil, errDictAllocate
	}

	// insert canonical event fields
	dict.Insert(num, cpython.NewPyObjectFromValue(evt.Num))
	dict.Insert(pid, cpython.NewPyObjectFromValue(evt.PID))
	dict.Insert(tid, cpython.NewPyObjectFromValue(evt.Tid))
	dict.Insert(cpu, cpython.NewPyObjectFromValue(evt.CPU))
	dict.Insert(name, cpython.NewPyObjectFromValue(evt.Name()))
	dict.Insert(cat, cpython.NewPyObjectFromValue(evt.Category().String()))
	dict.Insert(desc, cpython.NewPyObjectFromValue(evt.Description()))
	dict.Insert(host, cpython.NewPyObjectFromValue(hostname.Get()))
	dict.Insert(ts, cpython.NewPyObjectFromValue(evt.Time()))

	// insert process state fields
	ps := evt.PS
	if ps != nil {
		dict.Insert(ppid, cpython.NewPyObjectFromValue(ps.Ppid))
		dict.Insert(cwd, cpython.NewPyObjectFromValue(ps.Cwd))
		dict.Insert(exec, cpython.NewPyObjectFromValue(ps.Name))
		dict.Insert(cmdline, cpython.NewPyObjectFromValue(ps.Cmdline))
		dict.Insert(sid, cpython.NewPyObjectFromValue(ps.SID))
	}

	// insert event parameters
	pars := cpython.NewDict()
	for _, par := range evt.Params.WithoutNulls() {
		var val interface{}
		switch par.Type() {
		case params.Uint8:
			val = par.Value.Uint8()
		case params.Uint16, params.Port:
			val = par.Value.Uint16()
		case params.Uint32, params.PID, params.TID:
			val = par.Value.Uint32()
		case params.Uint64:
			val = par.Value.Uint64()
		case params.Time:
			val = par.Value.Time()
		case params.IP, params.IPv4, params.IPv6:
			val = par.Value.IP()
		default:
			val = par.String()
		}
		param := cpython.NewPyObjectFromValue(val)
		if param.IsNull() {
			continue
		}
		pars.Insert(cpython.PyUnicodeFromString(par.Name()), param)
	}

	dict.Insert(parameters, pars.Object())

	return dict, nil
}
