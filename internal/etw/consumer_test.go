/*
 * Copyright 2020-present by Nedim Sabic Sabic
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

package etw

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"github.com/rabbitstack/fibratus/internal/etw/processors"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/sys/etw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// recordingListener collects all events pushed to the queue.
type recordingListener struct {
	events []*event.Event
}

func (l *recordingListener) CanEnqueue() bool { return true }

func (l *recordingListener) ProcessEvent(e *event.Event) (bool, error) {
	l.events = append(l.events, e)
	return true, nil
}

// fileRecord builds a FileIo event record with the given opcode and buffer.
func fileRecord(t *testing.T, opcode uint8, buf []byte) *etw.EventRecord {
	t.Helper()
	b := make([]byte, len(buf))
	copy(b, buf)
	r := &etw.EventRecord{}
	r.Header.ProviderID = event.FileEventGUID
	r.Header.EventDescriptor.Opcode = opcode
	r.Header.ProcessID = 4
	r.Header.ThreadID = 8
	r.BufferLen = uint16(len(b))
	r.Buffer = uintptr(unsafe.Pointer(&b[0]))
	t.Cleanup(func() { _ = b })
	return r
}

// createFileBuf builds the CreateFile payload: Irp, FileObject, ThreadId,
// Options, Attributes, ShareAccess, and the null-terminated OpenPath.
func createFileBuf(t *testing.T, irp uint64, path string) []byte {
	t.Helper()
	b := make([]byte, 32)
	binary.LittleEndian.PutUint64(b[0:], irp)
	binary.LittleEndian.PutUint64(b[8:], 0xffffd78d920b6650) // FileObject
	s, err := windows.UTF16FromString(path)
	require.NoError(t, err)
	for _, c := range s {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

// fileOpEndBuf builds the FileOpEnd payload: Irp, ExtraInformation
// (the file disposition), and Status.
func fileOpEndBuf(irp, disposition uint64) []byte {
	b := make([]byte, 20)
	binary.LittleEndian.PutUint64(b[0:], irp)
	binary.LittleEndian.PutUint64(b[8:], disposition)
	return b
}

// TestConsumerReleasedCreateFileEvent ensures the CreateFile record
// held back by the file system approver is emitted as CreateFile when
// the matching FileOpEnd event arrives, instead of being typed as the
// state-only FileOpEnd event and dropped.
func TestConsumerReleasedCreateFileEvent(t *testing.T) {
	psnap := new(ps.SnapshotterMock)
	psnap.On("Find", mock.Anything).Return(&pstypes.PS{}, true)

	cfg := &config.Config{}
	evts := make(chan *event.Event, 10)
	chain := processors.NewChain(psnap, nil, cfg)
	c := NewConsumer(psnap, cfg, new(event.Sequencer), evts, chain, nil)
	l := &recordingListener{}
	c.q.RegisterListener(l)

	const irp = 0xffffd78d965e07c8

	create := fileRecord(t, event.CreateFileID, createFileBuf(t, irp, `\Device\HarddiskVolume1\Temp\file.txt`))
	require.NoError(t, c.ProcessEvent(create))
	require.Empty(t, l.events, "CreateFile must be held back until FileOpEnd arrives")

	end := fileRecord(t, event.FileOpEndID, fileOpEndBuf(irp, windows.FILE_CREATE))
	require.NoError(t, c.ProcessEvent(end))

	require.Len(t, l.events, 1)
	evt := l.events[0]
	assert.Equal(t, event.CreateFile, evt.Type)
	assert.False(t, evt.IsState())
	require.Len(t, evts, 1)
}
