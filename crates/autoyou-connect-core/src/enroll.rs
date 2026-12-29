// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Enrollment-lane IO shared by host and client. Enrollment frames use
//! generation 0 and stream 0, with a sequence that advances for every record
//! on this connection, including optional authentication and continuation.

use crate::{ConnectError, Delivery, Link};
use autoyou_connect_wire::{Frame, Lane, enrollment::Record};
use std::time::Duration;

pub const STEP_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_PREAUTH_FRAMES: usize = 16;

pub struct Exchange {
    outgoing: u64,
    remaining: usize,
}

impl Exchange {
    pub fn new() -> Self {
        Self { outgoing: 0, remaining: MAX_PREAUTH_FRAMES }
    }
}

pub async fn send(link: &dyn Link, record: &Record, exchange: &mut Exchange) -> Result<(), ConnectError> {
    let payload = record.to_vec()?;
    let sequence = exchange.outgoing;
    exchange.outgoing = sequence.checked_add(1).ok_or_else(|| ConnectError::Denied("too many enrollment frames".into()))?;
    link.send(Frame::new(Lane::Enrollment, 0, 0, sequence, payload), Delivery::Reliable).await?;
    Ok(())
}

/// Next enrollment record. Any other lane before admission is a violation.
pub async fn recv(link: &dyn Link, exchange: &mut Exchange) -> Result<Record, ConnectError> {
    let frame = tokio::time::timeout(STEP_TIMEOUT, link.recv()).await.map_err(|_| ConnectError::Timeout)??;
    exchange.remaining =
        exchange.remaining.checked_sub(1).ok_or_else(|| ConnectError::Denied("too many enrollment frames".into()))?;
    if frame.lane != Lane::Enrollment || frame.generation != 0 || frame.stream_id != 0 {
        return Err(ConnectError::Denied("frame before admission".into()));
    }
    Ok(Record::parse(&frame.payload)?)
}
