// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Connect logical byte streams: a full-duplex, flow-controlled pipe carried
//! as ordered frames on one `(lane, stream_id)`. Each frame payload is one
//! record: a one-byte tag followed by its body.
//!
//! | tag | record  | body                                   |
//! |-----|---------|----------------------------------------|
//! | 1   | Open    | JSON metadata (service, kind, ...)     |
//! | 2   | Data    | raw bytes, at most [`MAX_DATA_BYTES`]  |
//! | 3   | End     | empty: this direction is finished      |
//! | 4   | Abort   | UTF-8 reason: both directions are dead |
//! | 5   | Credit  | u64 big-endian: bytes the reader freed |
//! | 6   | Accept  | JSON metadata from the acceptor        |
//!
//! Streams opened by the initiator (client) use odd ids, the acceptor (host)
//! even ids, so both sides allocate without coordination.

use crate::{MAX_BLOCK_BYTES, ProtocolError};
use serde_json::Value;

pub const MAX_DATA_BYTES: usize = 48 * 1024;
/// Bytes a sender may have in flight before the receiver grants more.
pub const INITIAL_WINDOW: u64 = 2 * 1024 * 1024;
const MAX_METADATA_BYTES: usize = MAX_BLOCK_BYTES - 1;

#[derive(Debug, Clone, PartialEq)]
pub enum StreamRecord {
    Open(Value),
    Data(Vec<u8>),
    End,
    Abort(String),
    Credit(u64),
    Accept(Value),
}

impl StreamRecord {
    /// Encode a `Data` record directly from a byte slice with a single allocation.
    pub fn encode_data_slice(bytes: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        if bytes.len() > MAX_DATA_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        let mut out = Vec::with_capacity(1 + bytes.len());
        out.push(2);
        out.extend_from_slice(bytes);
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        if let Self::Data(bytes) = self {
            return Self::encode_data_slice(bytes);
        }
        let (tag, body) = match self {
            Self::Open(metadata) => (1u8, json(metadata)?),
            Self::Data(_) => unreachable!(),
            Self::End => (3, Vec::new()),
            Self::Abort(reason) => (4, reason.as_bytes().iter().copied().take(1024).collect()),
            Self::Credit(bytes) => (5, bytes.to_be_bytes().to_vec()),
            Self::Accept(metadata) => (6, json(metadata)?),
        };
        let mut out = Vec::with_capacity(1 + body.len());
        out.push(tag);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let (&tag, body) = bytes.split_first().ok_or(ProtocolError::IncompleteFrame)?;
        Ok(match tag {
            1 => Self::Open(parse(body)?),
            2 if body.len() <= MAX_DATA_BYTES => Self::Data(body.to_vec()),
            3 if body.is_empty() => Self::End,
            4 if body.len() <= 1024 => Self::Abort(String::from_utf8_lossy(body).into_owned()),
            5 if body.len() == 8 => {
                let mut value = [0u8; 8];
                value.copy_from_slice(body);
                Self::Credit(u64::from_be_bytes(value))
            }
            6 => Self::Accept(parse(body)?),
            _ => return Err(ProtocolError::InvalidFrame),
        })
    }
}

fn json(value: &Value) -> Result<Vec<u8>, ProtocolError> {
    let bytes = serde_json::to_vec(value).map_err(|_| ProtocolError::InvalidEnvelope)?;
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(ProtocolError::FrameTooLarge);
    }
    Ok(bytes)
}

fn parse(body: &[u8]) -> Result<Value, ProtocolError> {
    if body.len() > MAX_METADATA_BYTES {
        return Err(ProtocolError::FrameTooLarge);
    }
    let value: Value = serde_json::from_slice(body).map_err(|_| ProtocolError::InvalidEnvelope)?;
    if !value.is_object() {
        return Err(ProtocolError::InvalidEnvelope);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_round_trip_and_reject_malformed_bodies() {
        for record in [
            StreamRecord::Open(serde_json::json!({"service": "web", "kind": "tcp"})),
            StreamRecord::Data(vec![1, 2, 3]),
            StreamRecord::End,
            StreamRecord::Abort("refused".into()),
            StreamRecord::Credit(65536),
            StreamRecord::Accept(serde_json::json!({})),
        ] {
            assert_eq!(StreamRecord::decode(&record.encode().unwrap()).unwrap(), record);
        }
        assert!(StreamRecord::decode(&[]).is_err());
        assert!(StreamRecord::decode(&[3, 0]).is_err());
        assert!(StreamRecord::decode(&[5, 1, 2]).is_err());
        assert!(StreamRecord::decode(b"\x01[1]").is_err());
        assert!(StreamRecord::Data(vec![0; MAX_DATA_BYTES + 1]).encode().is_err());
    }
}
