// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Enrollment-lane IO shared by host and client. Enrollment frames use
//! generation 0, stream 0, sequence 0 and run in lock-step, as on the
//! AutoYou Iroh hosts.

use crate::{ConnectError, Delivery, Link};
use autoyou_connect_wire::{Frame, Lane, enrollment::Record};
use std::time::Duration;

pub const STEP_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_PREAUTH_FRAMES: usize = 16;

pub async fn send(link: &dyn Link, record: &Record) -> Result<(), ConnectError> {
    let payload = record.to_vec()?;
    link.send(Frame::new(Lane::Enrollment, 0, 0, 0, payload), Delivery::Reliable).await?;
    Ok(())
}

/// Next enrollment record. Any other lane before admission is a violation.
pub async fn recv(link: &dyn Link, budget: &mut usize) -> Result<Record, ConnectError> {
    let frame = tokio::time::timeout(STEP_TIMEOUT, link.recv()).await.map_err(|_| ConnectError::Timeout)??;
    *budget = budget.checked_sub(1).ok_or_else(|| ConnectError::Denied("too many enrollment frames".into()))?;
    if frame.lane != Lane::Enrollment || frame.generation != 0 || frame.stream_id != 0 {
        return Err(ConnectError::Denied("frame before admission".into()));
    }
    Ok(Record::parse(&frame.payload)?)
}
