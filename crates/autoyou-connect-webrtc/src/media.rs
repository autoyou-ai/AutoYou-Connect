// SPDX-License-Identifier: Apache-2.0

//! Encoded RTP media for native callers. Capture, codecs and OS permissions
//! belong to the platform layer. These types do not advertise an OS backend.

pub use str0m::bwe::BweKind;
pub use str0m::format::{Codec, PayloadParams};
pub use str0m::media::{Direction, KeyframeRequestKind, MediaData, MediaKind, Mid, Pt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaTrackSpec {
    pub kind: MediaKind,
    pub direction: Direction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaTrack {
    pub mid: Mid,
    pub kind: MediaKind,
    pub direction: Direction,
}
