// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Encoded media frames on [`crate::Lane::Media`]. Byte-compatible with the
//! AutoYou Iroh `AYMF` header. Capture and codecs stay in the platform layer
//! (MediaCodec, VideoToolbox, Media Foundation, WebCodecs); this module only
//! frames already-encoded bytes. `stream_id` = `source_id`, `sequence` = the
//! media sequence.

use crate::ProtocolError;

pub const MEDIA_HEADER_BYTES: usize = 64;
pub const MAX_VIDEO_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_AUDIO_FRAME_BYTES: usize = 16 * 1024;
pub const AUDIO_SAMPLE_RATE: u32 = 48_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MediaKind {
    Audio = 1,
    Camera = 2,
    Screen = 3,
    SystemAudio = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Codec {
    Opus = 1,
    H264 = 2,
    Vp8 = 3,
    Pcm16 = 4,
    /// Private Connect extension. Only after explicit desktop negotiation.
    ScreenJpeg = 128,
}

impl MediaKind {
    pub fn is_audio(self) -> bool {
        matches!(self, Self::Audio | Self::SystemAudio)
    }
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Audio,
            2 => Self::Camera,
            3 => Self::Screen,
            4 => Self::SystemAudio,
            _ => return None,
        })
    }
}

impl Codec {
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Opus,
            2 => Self::H264,
            3 => Self::Vp8,
            4 => Self::Pcm16,
            128 => Self::ScreenJpeg,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaHeader {
    pub kind: MediaKind,
    pub codec: Codec,
    pub keyframe: bool,
    pub generation: u64,
    pub authorization_epoch: u64,
    pub source_id: u64,
    pub sequence: u64,
    /// Sender's monotonic media clock. Never interpreted as a wall clock.
    pub timestamp_us: u64,
    pub duration_us: u32,
    pub length: usize,
    pub width: u16,
    pub height: u16,
    pub channels: u8,
}

impl MediaHeader {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.generation == 0 || self.source_id == 0 || self.duration_us == 0 || self.duration_us > 1_000_000 {
            return Err(ProtocolError::InvalidFrame);
        }
        if self.kind.is_audio() {
            if !matches!(self.codec, Codec::Opus | Codec::Pcm16)
                || !(1..=2).contains(&self.channels)
                || self.width != 0
                || self.height != 0
                || self.keyframe
                || self.length > MAX_AUDIO_FRAME_BYTES
            {
                return Err(ProtocolError::InvalidFrame);
            }
            if self.codec == Codec::Pcm16 {
                let expected = u64::from(AUDIO_SAMPLE_RATE) * u64::from(self.duration_us) * u64::from(self.channels) * 2;
                if expected % 1_000_000 != 0 || self.length as u64 != expected / 1_000_000 {
                    return Err(ProtocolError::InvalidFrame);
                }
            }
        } else if !(matches!(self.codec, Codec::H264 | Codec::Vp8)
            || (self.codec == Codec::ScreenJpeg && self.kind == MediaKind::Screen && self.keyframe))
            || self.channels != 0
            || self.width == 0
            || self.height == 0
            || self.width > 8192
            || self.height > 8192
            || self.length > MAX_VIDEO_FRAME_BYTES
        {
            return Err(ProtocolError::InvalidFrame);
        }
        if self.length == 0 {
            return Err(ProtocolError::InvalidFrame);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; MEDIA_HEADER_BYTES], ProtocolError> {
        self.validate()?;
        let mut out = [0u8; MEDIA_HEADER_BYTES];
        out[..4].copy_from_slice(b"AYMF");
        out[4] = 1;
        out[5] = self.kind as u8;
        out[6] = self.codec as u8;
        out[7] = u8::from(self.keyframe);
        for (offset, value) in [
            (8, self.generation),
            (16, self.authorization_epoch),
            (24, self.source_id),
            (32, self.sequence),
            (40, self.timestamp_us),
        ] {
            out[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
        }
        out[48..52].copy_from_slice(&self.duration_us.to_be_bytes());
        out[52..56].copy_from_slice(&(self.length as u32).to_be_bytes());
        out[56..58].copy_from_slice(&self.width.to_be_bytes());
        out[58..60].copy_from_slice(&self.height.to_be_bytes());
        out[60] = self.channels;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != MEDIA_HEADER_BYTES {
            return Err(ProtocolError::IncompleteFrame);
        }
        if &bytes[..4] != b"AYMF" || bytes[4] != 1 || bytes[7] > 1 || bytes[61..] != [0, 0, 0] {
            return Err(ProtocolError::InvalidFrame);
        }
        let kind = MediaKind::from_u8(bytes[5]).ok_or(ProtocolError::InvalidFrame)?;
        let codec = Codec::from_u8(bytes[6]).ok_or(ProtocolError::InvalidFrame)?;
        let u64_at = |offset: usize| {
            let mut value = [0u8; 8];
            value.copy_from_slice(&bytes[offset..offset + 8]);
            u64::from_be_bytes(value)
        };
        let u32_at = |offset: usize| {
            let mut value = [0u8; 4];
            value.copy_from_slice(&bytes[offset..offset + 4]);
            u32::from_be_bytes(value)
        };
        let u16_at = |offset: usize| u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let header = Self {
            kind,
            codec,
            keyframe: bytes[7] == 1,
            generation: u64_at(8),
            authorization_epoch: u64_at(16),
            source_id: u64_at(24),
            sequence: u64_at(32),
            timestamp_us: u64_at(40),
            duration_us: u32_at(48),
            length: u32_at(52) as usize,
            width: u16_at(56),
            height: u16_at(58),
            channels: bytes[60],
        };
        header.validate()?;
        Ok(header)
    }
}

/// One complete encoded media unit: header plus payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaFrame {
    pub header: MediaHeader,
    pub data: Vec<u8>,
}

impl MediaFrame {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        if self.data.len() != self.header.length {
            return Err(ProtocolError::InvalidFrame);
        }
        let mut bytes = Vec::with_capacity(MEDIA_HEADER_BYTES + self.data.len());
        bytes.extend_from_slice(&self.header.encode()?);
        bytes.extend_from_slice(&self.data);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < MEDIA_HEADER_BYTES {
            return Err(ProtocolError::IncompleteFrame);
        }
        let header = MediaHeader::decode(&bytes[..MEDIA_HEADER_BYTES])?;
        if bytes.len() != MEDIA_HEADER_BYTES + header.length {
            return Err(ProtocolError::InvalidFrame);
        }
        Ok(Self { header, data: bytes[MEDIA_HEADER_BYTES..].to_vec() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audio() -> MediaHeader {
        MediaHeader {
            kind: MediaKind::Audio,
            codec: Codec::Pcm16,
            keyframe: false,
            generation: 3,
            authorization_epoch: 1,
            source_id: 1,
            sequence: 9,
            timestamp_us: 20_000,
            duration_us: 20_000,
            length: 1920,
            width: 0,
            height: 0,
            channels: 1,
        }
    }

    #[test]
    fn pcm_audio_frame_round_trips_and_length_is_checked() {
        let frame = MediaFrame { header: audio(), data: vec![0; 1920] };
        assert_eq!(MediaFrame::decode(&frame.encode().unwrap()).unwrap(), frame);
        let wrong = MediaHeader { length: 1000, ..audio() };
        assert!(wrong.encode().is_err());
    }

    #[test]
    fn video_requires_dimensions_and_video_codec() {
        let video = MediaHeader {
            kind: MediaKind::Camera,
            codec: Codec::H264,
            keyframe: true,
            channels: 0,
            width: 1280,
            height: 720,
            length: 50_000,
            ..audio()
        };
        assert!(video.encode().is_ok());
        assert!(MediaHeader { codec: Codec::Opus, ..video.clone() }.encode().is_err());
        assert!(MediaHeader { width: 0, ..video }.encode().is_err());
    }
}
