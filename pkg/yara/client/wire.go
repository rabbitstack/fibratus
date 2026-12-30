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
	"encoding/binary"
	"fmt"
	"io"

	scannerv1 "github.com/rabbitstack/fibratus/api/scanner/v1"
	"google.golang.org/protobuf/proto"
)

// maxResponseSize limits what a scanner that was taken over can make the sensor
// allocate. A decoded message can be a hundred times larger than its bytes.
const maxResponseSize = 256 << 10

// headerSize is the size of the length that precedes each message.
const headerSize = 4

func writeRequest(w io.Writer, req *scannerv1.Request) error {
	buf := make([]byte, headerSize, headerSize+proto.Size(req))
	buf, err := proto.MarshalOptions{UseCachedSize: true}.MarshalAppend(buf, req)
	if err != nil {
		return err
	}
	binary.LittleEndian.PutUint32(buf, uint32(len(buf)-headerSize))
	_, err = w.Write(buf)
	return err
}

func readResponse(r io.Reader) (*scannerv1.Response, error) {
	var header [headerSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := binary.LittleEndian.Uint32(header[:])
	if size > maxResponseSize {
		return nil, fmt.Errorf("the response has %d bytes, but the limit is %d", size, maxResponseSize)
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	resp := new(scannerv1.Response)
	if err := proto.Unmarshal(body, resp); err != nil {
		return nil, fmt.Errorf("invalid response: %w", err)
	}
	return resp, nil
}
