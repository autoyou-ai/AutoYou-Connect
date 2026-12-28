// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Per-(lane, stream) reordering. On Iroh every frame travels on its own QUIC
//! stream, so frames can overtake each other; the receiver restores order with
//! bounded memory, exactly as the AutoYou Iroh hosts do.

use crate::{Frame, ProtocolError};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

pub const MAX_LOGICAL_STREAMS: usize = 256;
pub const MAX_REORDER_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SEQUENCE_GAP: u64 = 256;
const MAX_RETIRED_TOMBSTONES: usize = 4096;

#[derive(Default)]
struct Stream {
    next: u64,
    pending: BTreeMap<u64, Frame>,
}

#[derive(Default)]
pub struct OrderedReceiver {
    streams: HashMap<(u8, u64), Stream>,
    retired_set: HashSet<(u8, u64)>,
    retired_fifo: VecDeque<(u8, u64)>,
    bytes: usize,
}

impl OrderedReceiver {
    pub fn receive(&mut self, frame: Frame) -> Result<Vec<Frame>, ProtocolError> {
        let key = (frame.lane as u8, frame.stream_id);
        if self.retired_set.contains(&key) {
            return Ok(Vec::new());
        }
        if key.1 != 0
            && !self.streams.contains_key(&key)
            && self.streams.len() >= MAX_LOGICAL_STREAMS
            && self.streams.keys().filter(|(_, id)| *id != 0).count() >= MAX_LOGICAL_STREAMS
        {
            return Err(ProtocolError::FrameTooLarge);
        }
        let stream = self.streams.entry(key).or_default();
        if frame.sequence < stream.next || stream.pending.contains_key(&frame.sequence) {
            return Ok(Vec::new());
        }
        if frame.sequence - stream.next >= MAX_SEQUENCE_GAP || self.bytes.saturating_add(frame.payload.len()) > MAX_REORDER_BYTES
        {
            return Err(ProtocolError::FrameTooLarge);
        }
        self.bytes += frame.payload.len();
        stream.pending.insert(frame.sequence, frame);
        let mut ready = Vec::new();
        while let Some(frame) = stream.pending.remove(&stream.next) {
            self.bytes -= frame.payload.len();
            stream.next = stream.next.checked_add(1).ok_or(ProtocolError::InvalidFrame)?;
            ready.push(frame);
        }
        Ok(ready)
    }

    /// Forget a finished stream. Late frames for it are dropped. Tombstones
    /// are bounded in a strict FIFO ring so recently retired streams never
    /// lose protection when older ones age out.
    pub fn retire(&mut self, lane: u8, stream_id: u64) {
        let key = (lane, stream_id);
        if let Some(stream) = self.streams.remove(&key) {
            self.bytes -= stream.pending.values().map(|frame| frame.payload.len()).sum::<usize>();
        }
        if self.retired_set.insert(key) {
            if self.retired_fifo.len() >= MAX_RETIRED_TOMBSTONES
                && let Some(oldest) = self.retired_fifo.pop_front()
            {
                self.retired_set.remove(&oldest);
            }
            self.retired_fifo.push_back(key);
        }
    }

    pub fn buffered_bytes(&self) -> usize {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Lane;

    fn frame(stream_id: u64, sequence: u64) -> Frame {
        Frame::new(Lane::Http, 1, stream_id, sequence, vec![sequence as u8])
    }

    #[test]
    fn order_is_per_stream_and_duplicates_are_bounded() {
        let mut receiver = OrderedReceiver::default();
        assert!(receiver.receive(frame(1, 1)).unwrap().is_empty());
        assert_eq!(receiver.receive(frame(2, 0)).unwrap()[0].stream_id, 2);
        let ready = receiver.receive(frame(1, 0)).unwrap();
        assert_eq!(ready.iter().map(|frame| frame.sequence).collect::<Vec<_>>(), [0, 1]);
        assert!(receiver.receive(frame(1, 1)).unwrap().is_empty());
        assert!(receiver.receive(frame(1, u64::MAX)).is_err());
        receiver.retire(Lane::Http as u8, 1);
        assert_eq!(receiver.buffered_bytes(), 0);
        assert!(receiver.receive(frame(1, 2)).unwrap().is_empty());
    }

    #[test]
    fn stream_flood_cannot_create_unbounded_state() {
        let mut receiver = OrderedReceiver::default();
        // Zero carries session envelopes and does not consume a logical stream slot.
        let limit = MAX_LOGICAL_STREAMS as u64;
        for id in 1..=limit {
            receiver.receive(frame(id, 0)).unwrap();
        }
        assert!(receiver.receive(frame(limit + 1, 0)).is_err());
        assert_eq!(receiver.receive(frame(0, 0)).unwrap().len(), 1);
        assert_eq!(receiver.receive(frame(1, 1)).unwrap().len(), 1);
        assert!(receiver.receive(frame(limit + 2, 0)).is_err());
        receiver.retire(Lane::Http as u8, 1);
        assert_eq!(receiver.receive(frame(limit + 2, 0)).unwrap().len(), 1);
        assert_eq!(receiver.streams.len(), MAX_LOGICAL_STREAMS + 1);
    }

    #[test]
    fn fifo_retired_tombstones_never_evict_recent_streams() {
        let mut receiver = OrderedReceiver::default();
        for id in 1..=(MAX_RETIRED_TOMBSTONES as u64 + 500) {
            receiver.retire(Lane::Http as u8, id);
        }
        // Recent streams remain tombstoned even after crossing MAX_RETIRED_TOMBSTONES.
        let recent = MAX_RETIRED_TOMBSTONES as u64 + 500;
        assert!(receiver.receive(frame(recent, 0)).unwrap().is_empty());
        assert_eq!(receiver.buffered_bytes(), 0);
    }
}
