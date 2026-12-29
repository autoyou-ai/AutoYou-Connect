// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;

async fn peers() -> (WebRtcLink, WebRtcLink) {
    let config = WebRtcConfig::loopback();
    let offer = Offer::create(&config).await.unwrap();
    let answer = Answer::create(&config, offer.sdp(), &[92; 32]).await.unwrap();
    let answer_sdp = answer.sdp().to_owned();
    let (client, host) =
        tokio::join!(offer.connect(&answer_sdp, &[93; 32], Some(public_key(&[92; 32])), SESSION_ALPN), answer.connect());
    (client.unwrap(), host.unwrap())
}

async fn rejects_reliable_fragment(tag: u8, payload_bytes: usize) {
    let (client, host) = peers().await;
    let frame = Frame::new(Lane::Application, 1, 0, 0, vec![94; payload_bytes]);
    let mut fragment = BytesMut::new();
    fragment.extend_from_slice(&[tag]);
    fragment.extend_from_slice(&frame.encode().unwrap());
    client.reliable.send_binary(&fragment).await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), host.recv()).await.unwrap();
    client.close(0, "test complete");
    host.close(0, "test complete");
    assert!(matches!(result, Err(LinkError::Closed(_))), "malformed framing reached the application");
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_reliable_fragment_is_rejected_before_assembly() {
    rejects_reliable_fragment(0, FRAGMENT_BYTES + 1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_reliable_fragment_tag_is_rejected() {
    rejects_reliable_fragment(2, 4).await;
}

async fn wait_until(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn unread_reliable_frames_keep_the_byte_quota_until_received() {
    let (client, host) = peers().await;
    let frame = Frame::new(Lane::Application, 1, 0, 0, vec![94; 4]);
    let bytes = frame.encode().unwrap().len();
    host.budget.forget_permits(MAX_INBOUND_BYTES - bytes);
    client.send(frame.clone(), Delivery::Reliable).await.unwrap();
    wait_until(|| host.budget.available_permits() == 0).await;
    client.send(frame.clone(), Delivery::Reliable).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), host.closed()).await.unwrap();
    assert_eq!(host.budget.available_permits(), 0);
    let actual = host.recv().await.unwrap();
    assert_eq!(actual.payload, frame.payload);
    assert_eq!(host.budget.available_permits(), bytes);
    assert!(host.budget.is_closed());
    assert_eq!(host.recv().await.unwrap_err(), LinkError::Closed("inbound budget exceeded".into()));
    client.close(0, "test complete");
    host.close(0, "test complete");
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_stops_fragment_admission_but_preserves_queued_frames_and_the_first_reason() {
    let (client, host) = peers().await;
    let frame = Frame::new(Lane::Application, 1, 0, 0, vec![94; 4]);
    let bytes = frame.encode().unwrap().len();
    client.send(frame.clone(), Delivery::Reliable).await.unwrap();
    wait_until(|| host.inbound.try_lock().is_ok_and(|queue| !queue.is_empty())).await;

    host.close(0, "test cancelled");
    host.close(0, "duplicate close");
    assert!(host.budget.is_closed());
    assert!(!charge(&host.budget, &mut None, 1));
    assert_eq!(host.budget.available_permits(), MAX_INBOUND_BYTES - bytes);
    assert_eq!(host.recv().await.unwrap().payload, frame.payload);
    assert_eq!(host.budget.available_permits(), MAX_INBOUND_BYTES);
    assert_eq!(host.closed().await, "test cancelled");
    assert_eq!(host.recv().await.unwrap_err(), LinkError::Closed("test cancelled".into()));
    client.close(0, "test complete");
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_the_link_releases_an_incomplete_reliable_frame() {
    let (client, host) = peers().await;
    let mut fragment = BytesMut::new();
    fragment.extend_from_slice(&[1, b'A', b'Y']);
    client.reliable.send_binary(&fragment).await.unwrap();
    wait_until(|| host.budget.available_permits() == MAX_INBOUND_BYTES - 2).await;
    host.close(0, "test cancelled");
    wait_until(|| host.budget.available_permits() == MAX_INBOUND_BYTES).await;
    client.close(0, "test complete");
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_incomplete_unordered_media_releases_its_quota() {
    let (client, host) = peers().await;
    let mut fragment = BytesMut::new();
    fragment.extend_from_slice(&1u32.to_be_bytes());
    fragment.extend_from_slice(&0u16.to_be_bytes());
    fragment.extend_from_slice(&2u16.to_be_bytes());
    fragment.extend_from_slice(&vec![94; FRAGMENT_BYTES]);
    client.media.send_binary(&fragment).await.unwrap();
    wait_until(|| host.budget.available_permits() == MAX_INBOUND_BYTES - FRAGMENT_BYTES).await;
    host.close(0, "test cancelled");
    wait_until(|| host.budget.available_permits() == MAX_INBOUND_BYTES).await;
    client.close(0, "test complete");
}
