// SPDX-License-Identifier: Apache-2.0

//! Real loopback RTP/SRTP and call-channel tests, independent of capture devices.
//! H264 bytes are opaque original transport fixtures, not a decoder conformance test.

use autoyou_connect_webrtc::media::{Codec, Direction, MediaKind, MediaTrackSpec};
use autoyou_connect_webrtc::{DataChannelSpec, RtcPeer, RtcPeerConfig};
use std::time::Duration;

fn video_fixture() -> Vec<u8> {
    let mut frame = vec![0, 0, 0, 1, 0x65]; // Annex-B IDR NAL, spanning several RTP packets.
    frame.extend(std::iter::repeat_n(0x88, 5000));
    frame
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_h264_opus_and_control_share_an_authenticated_webrtc_connection() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let specs = [
            MediaTrackSpec { kind: MediaKind::Video, direction: Direction::SendRecv },
            MediaTrackSpec { kind: MediaKind::Audio, direction: Direction::SendRecv },
        ];
        let (sender, offer, mids) = RtcPeer::create_offer_with_media(
            &RtcPeerConfig::loopback(),
            &[DataChannelSpec::reliable("voice_call_control")],
            &specs,
        )
        .await
        .unwrap();
        assert!(offer.contains("m=video ") && offer.contains("m=audio "));
        let (receiver, answer) = RtcPeer::accept_offer(&RtcPeerConfig::loopback(), &offer).await.unwrap();
        sender.accept_answer(&answer).await.unwrap();
        sender.wait_connected(Duration::from_secs(5)).await.unwrap();
        receiver.wait_connected(Duration::from_secs(5)).await.unwrap();
        let mut tracks = receiver.media_tracks();
        tracks.wait_for(|value| value.len() == 2).await.unwrap();
        let video_params = sender.media_parameters(mids[0]).await.unwrap();
        let h264 = video_params.iter().find(|params| params.spec().codec == Codec::H264).unwrap().pt();
        let audio_params = sender.media_parameters(mids[1]).await.unwrap();
        let opus = audio_params.iter().find(|params| params.spec().codec == Codec::Opus).unwrap().pt();
        let frame = video_fixture();
        sender.send_encoded(mids[0], h264, Duration::from_millis(100), frame.clone()).await.unwrap();
        sender.send_encoded(mids[1], opus, Duration::from_millis(100), vec![0xf8, 0xff, 0xfe]).await.unwrap();
        let video = receiver.next_video().await.unwrap();
        assert_eq!(video.params.spec().codec, Codec::H264);
        assert_eq!(video.data.as_ref(), frame);
        assert!(video.is_keyframe());
        let audio = receiver.next_audio().await.unwrap();
        assert_eq!(audio.params.spec().codec, Codec::Opus);
        assert_eq!(audio.data.as_ref(), &[0xf8, 0xff, 0xfe]);
        let reverse_video = receiver.media_parameters(video.mid).await.unwrap();
        let reverse_h264 = reverse_video.iter().find(|params| params.spec().codec == Codec::H264).unwrap().pt();
        receiver.send_encoded(video.mid, reverse_h264, Duration::from_millis(200), frame.clone()).await.unwrap();
        assert_eq!(sender.next_video().await.unwrap().data.as_ref(), frame);
        let reverse_audio = receiver.media_parameters(audio.mid).await.unwrap();
        let reverse_opus = reverse_audio.iter().find(|params| params.spec().codec == Codec::Opus).unwrap().pt();
        receiver.send_encoded(audio.mid, reverse_opus, Duration::from_millis(200), vec![0xf8, 0xff, 0xfe]).await.unwrap();
        assert_eq!(sender.next_audio().await.unwrap().data.as_ref(), &[0xf8, 0xff, 0xfe]);
        let send_control = sender.channel_by_label("voice_call_control").await.unwrap();
        send_control.wait_open().await.unwrap();
        let receive_control = receiver.next_incoming_channel().await.unwrap();
        send_control.send_text("synthetic authenticated call control").await.unwrap();
        assert_eq!(receive_control.recv().await.unwrap().data.as_ref(), b"synthetic authenticated call control");
        assert!(sender.send_encoded(mids[0], h264, Duration::ZERO, vec![0; 4 * 1024 * 1024 + 1]).await.is_err());
        assert!(sender.send_encoded(mids[1], opus, Duration::ZERO, vec![0; 16385]).await.is_err());
        sender.close();
        receiver.close();
    })
    .await
    .expect("Native RTP and control loopback timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_video_consumer_requests_a_keyframe_without_blocking_audio_or_control() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let specs = [
            MediaTrackSpec { kind: MediaKind::Video, direction: Direction::SendRecv },
            MediaTrackSpec { kind: MediaKind::Audio, direction: Direction::SendRecv },
        ];
        let (sender, offer, mids) =
            RtcPeer::create_offer_with_media(&RtcPeerConfig::loopback(), &[DataChannelSpec::reliable("control")], &specs)
                .await
                .unwrap();
        let (receiver, answer) = RtcPeer::accept_offer(&RtcPeerConfig::loopback(), &offer).await.unwrap();
        sender.accept_answer(&answer).await.unwrap();
        sender.wait_connected(Duration::from_secs(5)).await.unwrap();
        let video_params = sender.media_parameters(mids[0]).await.unwrap();
        let h264 = video_params.iter().find(|params| params.spec().codec == Codec::H264).unwrap().pt();
        let audio_params = sender.media_parameters(mids[1]).await.unwrap();
        let opus = audio_params.iter().find(|params| params.spec().codec == Codec::Opus).unwrap().pt();
        for i in 0..8 {
            sender.send_encoded(mids[0], h264, Duration::from_millis(i * 30), video_fixture()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let mut keyframes = sender.keyframe_requests();
        tokio::time::timeout(
            Duration::from_secs(3),
            keyframes.wait_for(|counts| counts.get(&mids[0]).is_some_and(|count| *count > 0)),
        )
        .await
        .expect("RTCP keyframe request was not delivered")
        .unwrap();
        sender.send_encoded(mids[1], opus, Duration::from_millis(300), vec![0xf8, 0xff, 0xfe]).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), receiver.next_audio())
                .await
                .expect("Video backpressure blocked audio")
                .unwrap()
                .params
                .spec()
                .codec,
            Codec::Opus
        );
        let channel = sender.channel_by_label("control").await.unwrap();
        channel.wait_open().await.unwrap();
        let incoming = receiver.next_incoming_channel().await.unwrap();
        channel.send_text("stop").await.unwrap();
        assert_eq!(incoming.recv().await.unwrap().data.as_ref(), b"stop");
        sender.close();
        receiver.close();
    })
    .await
    .expect("Video backpressure blocked call control or audio");
}
