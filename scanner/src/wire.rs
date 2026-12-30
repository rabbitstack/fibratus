// Copyright 2026 by Nedim Sabic Sabic
// https://www.fibratus.io
// All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//  http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Framing of the messages. Each one is preceded by its length.

use std::io::{self, Read, Write};

use prost::Message;

use crate::messages::{Request, Response};

/// Size limit of a request. The sensor sends up to 64 MB of rules at once.
pub const MAX_REQUEST_SIZE: usize = 72 << 20;

/// Reads the next request. Returns `None` when the sensor closed the pipe.
///
/// # Errors
///
/// Fails if the pipe breaks inside of a message, or if the message is too
/// large or malformed.
pub fn read_request(r: &mut impl Read) -> io::Result<Option<Request>> {
    let mut header = [0u8; 4];
    let n = r.by_ref().take(1).read(&mut header[..1])?;
    if n == 0 {
        return Ok(None);
    }
    r.read_exact(&mut header[1..])?;

    let size = u32::from_le_bytes(header) as usize;
    if size > MAX_REQUEST_SIZE {
        return Err(invalid(format!("request of {size} bytes is too large")));
    }
    let mut body = Vec::new();
    // the buffer grows with the data and not with the claimed length
    if r.take(size as u64).read_to_end(&mut body)? != size {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    match Request::decode(body.as_slice()) {
        Ok(request) => Ok(Some(request)),
        Err(e) => Err(invalid(e.to_string())),
    }
}

/// Writes the response with a single write.
///
/// # Errors
///
/// Fails if the sensor closed the pipe.
pub fn write_response(w: &mut impl Write, response: &Response) -> io::Result<()> {
    let size = response.encoded_len();
    let header = u32::try_from(size).map_err(|e| invalid(e.to_string()))?;
    let mut buf = Vec::with_capacity(size + 4);
    buf.extend_from_slice(&header.to_le_bytes());
    buf.extend_from_slice(&response.encode_to_vec());
    w.write_all(&buf)
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{PingRequest, PingResponse, request, response};

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut buf = (body.len() as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(body);
        buf
    }

    #[test]
    fn reads_requests_until_the_pipe_closes() {
        let ping = |id| Request {
            id,
            kind: Some(request::Kind::Ping(PingRequest {})),
        };
        let mut buf = frame(&ping(1).encode_to_vec());
        buf.extend(frame(&ping(2).encode_to_vec()));
        let mut r = buf.as_slice();
        assert_eq!(read_request(&mut r).unwrap(), Some(ping(1)));
        assert_eq!(read_request(&mut r).unwrap(), Some(ping(2)));
        assert_eq!(read_request(&mut r).unwrap(), None);
    }

    // The client of the sensor writes these files and tests them as well.
    #[test]
    fn reads_and_writes_the_samples() {
        let samples = include_bytes!("../../api/scanner/v1/testdata/requests.bin");
        let mut r = samples.as_slice();
        let mut copy = Vec::new();
        while let Some(request) = read_request(&mut r).unwrap() {
            assert!(request.kind.is_some());
            copy.extend(frame(&request.encode_to_vec()));
        }
        assert_eq!(copy, samples);

        let samples = include_bytes!("../../api/scanner/v1/testdata/responses.bin");
        let mut r = samples.as_slice();
        let mut copy = Vec::new();
        while !r.is_empty() {
            let (header, rest) = r.split_at(4);
            let size = u32::from_le_bytes(header.try_into().unwrap()) as usize;
            let response = Response::decode(&rest[..size]).unwrap();
            assert!(response.kind.is_some());
            write_response(&mut copy, &response).unwrap();
            r = &rest[size..];
        }
        assert_eq!(copy, samples);
    }

    #[test]
    fn rejects_malformed_frames() {
        let cases: [(&str, Vec<u8>, io::ErrorKind); 4] = [
            ("cut header", vec![1, 0], io::ErrorKind::UnexpectedEof),
            (
                "cut body",
                vec![9, 0, 0, 0, 1],
                io::ErrorKind::UnexpectedEof,
            ),
            (
                "too large",
                u32::MAX.to_le_bytes().to_vec(),
                io::ErrorKind::InvalidData,
            ),
            ("no message", frame(&[0xff; 8]), io::ErrorKind::InvalidData),
        ];
        for (name, buf, kind) in cases {
            let e = read_request(&mut buf.as_slice()).unwrap_err();
            assert_eq!(e.kind(), kind, "{name}");
        }
    }

    #[test]
    fn writes_the_length_first() {
        let response = Response {
            id: 7,
            kind: Some(response::Kind::Ping(PingResponse {})),
        };
        let mut buf = Vec::new();
        write_response(&mut buf, &response).unwrap();
        assert_eq!(buf, frame(&response.encode_to_vec()));
    }
}
