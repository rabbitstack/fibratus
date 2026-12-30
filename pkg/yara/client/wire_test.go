/*
 * Copyright 2021-present by Nedim Sabic Sabic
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

package client

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	scannerv1 "github.com/rabbitstack/fibratus/api/scanner/v1"
	"github.com/rabbitstack/fibratus/pkg/yara/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestWriteRequest(t *testing.T) {
	req := &scannerv1.Request{Id: 7, Kind: &scannerv1.Request_Ping{Ping: &scannerv1.PingRequest{}}}
	var buf bytes.Buffer
	require.NoError(t, writeRequest(&buf, req))
	assert.Equal(t, []byte{4, 0, 0, 0}, buf.Bytes()[:4])

	got, err := readRequest(&buf)
	require.NoError(t, err)
	assert.True(t, proto.Equal(req, got))
}

func TestReadResponse(t *testing.T) {
	var tests = []struct {
		name string
		data []byte
		err  string
	}{
		{"nothing", nil, "EOF"},
		{"cut header", []byte{1, 0}, "unexpected EOF"},
		{"cut body", []byte{9, 0, 0, 0, 1}, "unexpected EOF"},
		{"too large", []byte{1, 0, 4, 0}, "the response has 262145 bytes"},
		{"no message", []byte{2, 0, 0, 0, 0xff, 0xff}, "invalid response"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readResponse(bytes.NewReader(tt.data))
			require.ErrorContains(t, err, tt.err)
		})
	}
}

// The samples are also read by the tests of the scanner.
func samples(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "api", "scanner", "v1", "testdata", name))
	require.NoError(t, err)
	return data
}

func sampleRequests() []*scannerv1.Request {
	return []*scannerv1.Request{
		{Id: 1, Kind: &scannerv1.Request_Hello{Hello: &scannerv1.HelloRequest{ProtocolVersion: 1, MaxFileSize: 1 << 33, MaxResponseSize: 4096, FastScan: true}}},
		{Id: 2, Kind: &scannerv1.Request_LoadRules{LoadRules: &scannerv1.LoadRulesRequest{Generation: 3, Sources: []*scannerv1.RuleSource{
			{Id: "default:C:\\Rules\\a.yar", Namespace: "default", Content: []byte("rule a { condition: true }")},
			{Id: "empty"},
		}}}},
		{Id: 3, Kind: &scannerv1.Request_Scan{Scan: &scannerv1.ScanRequest{TimeoutMs: 10000, Target: &scannerv1.ScanRequest_Process{Process: &scannerv1.ProcessTarget{Handle: 0x1234}}}}},
		{Id: 4, Kind: &scannerv1.Request_Scan{Scan: &scannerv1.ScanRequest{TimeoutMs: 10000, Target: &scannerv1.ScanRequest_File{File: &scannerv1.FileTarget{Handle: 1 << 40}}}}},
		{Id: 5, Kind: &scannerv1.Request_Scan{Scan: &scannerv1.ScanRequest{Target: &scannerv1.ScanRequest_Data{Data: []byte{0, 0xff}}}}},
		{Id: 1<<64 - 1, Kind: &scannerv1.Request_Ping{Ping: &scannerv1.PingRequest{}}},
	}
}

func sampleResponses() []*scannerv1.Response {
	return []*scannerv1.Response{
		{Id: 1, Kind: &scannerv1.Response_Hello{Hello: &scannerv1.HelloResponse{ProtocolVersion: 1, EngineVersion: "1.25.0"}}},
		{Id: 2, Kind: &scannerv1.Response_LoadRules{LoadRules: &scannerv1.LoadRulesResponse{Generation: 3, Rules: 1, Truncated: true, Errors: []*scannerv1.RuleError{
			{SourceId: "empty", Line: 7, Message: "syntax error: ä"},
		}}}},
		{Id: 3, Kind: &scannerv1.Response_Scan{Scan: &scannerv1.ScanResponse{
			Status: scannerv1.ScanStatus_SCAN_STATUS_COMPLETED, ScannedBytes: 1 << 33, DurationMs: 250, Truncated: true,
			Matches: []*scannerv1.RuleMatch{{
				Rule: "a", Namespace: "default", Tags: []string{"T1055", "T1027"},
				Metas: []*scannerv1.Meta{
					{Identifier: "score", Value: &scannerv1.Meta_Integer{Integer: -80}},
					{Identifier: "weight", Value: &scannerv1.Meta_Float{Float: 0.5}},
					{Identifier: "packed", Value: &scannerv1.Meta_Boolean{Boolean: false}},
					{Identifier: "threat_name", Value: &scannerv1.Meta_Text{Text: "Test"}},
					{Identifier: "raw", Value: &scannerv1.Meta_Data{Data: []byte{0xff, 0xfe}}},
				},
				Strings: []*scannerv1.StringMatch{{Identifier: "$a", Offset: 0x7ff612340000, Data: []byte("MZ\x00")}},
			}},
		}}},
		{Id: 4, Kind: &scannerv1.Response_Scan{Scan: &scannerv1.ScanResponse{Status: scannerv1.ScanStatus_SCAN_STATUS_FAILED, Error: "no access"}}},
		{Id: 1<<64 - 1, Kind: &scannerv1.Response_Ping{Ping: &scannerv1.PingResponse{}}},
	}
}

// Run the tests with UPDATE_SAMPLES=1 after changing the samples. Both sides
// have to be adapted then.
func TestSamples(t *testing.T) {
	var requests, responses []byte
	for _, req := range sampleRequests() {
		requests = append(requests, frame(req)...)
	}
	for _, resp := range sampleResponses() {
		responses = append(responses, frame(resp)...)
	}
	if os.Getenv("UPDATE_SAMPLES") != "" {
		dir := filepath.Join("..", "..", "..", "api", "scanner", "v1", "testdata")
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "requests.bin"), requests, 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "responses.bin"), responses, 0o644))
	}
	assert.Equal(t, samples(t, "requests.bin"), requests)

	r := bytes.NewReader(samples(t, "responses.bin"))
	for _, want := range sampleResponses() {
		got, err := readResponse(r)
		require.NoError(t, err)
		assert.True(t, proto.Equal(want, got), "%v", got)
	}
	_, err := readResponse(r)
	require.ErrorIs(t, err, io.EOF)
}

func TestNewResult(t *testing.T) {
	result := newResult(sampleResponses()[2].GetScan())
	assert.Equal(t, Result{
		ScannedBytes: 1 << 33,
		Duration:     250 * time.Millisecond,
		Truncated:    true,
		Matches: []types.MatchRule{{
			Rule: "a", Namespace: "default", Tags: []string{"T1055", "T1027"},
			Metas: []types.Meta{
				{Identifier: "score", Value: -80},
				{Identifier: "weight", Value: 0.5},
				{Identifier: "packed", Value: false},
				{Identifier: "threat_name", Value: "Test"},
				{Identifier: "raw", Value: "\xff\xfe"},
			},
			Strings: []types.MatchString{{Name: "$a", Offset: 0x7ff612340000, Data: []byte("MZ\x00")}},
		}},
	}, result)

	assert.Nil(t, newResult(&scannerv1.ScanResponse{}).Matches)
}

func FuzzReadResponse(f *testing.F) {
	data := samples(f, "responses.bin")
	f.Add(data)
	for r := bytes.NewReader(data); r.Len() > 0; {
		resp, err := readResponse(r)
		require.NoError(f, err)
		f.Add(frame(resp))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		for {
			resp, err := readResponse(r)
			if err != nil {
				return
			}
			newResult(resp.GetScan())
		}
	})
}
