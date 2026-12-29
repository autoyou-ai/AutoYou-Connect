// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[tokio::test(flavor = "multi_thread")]
async fn unread_quic_frames_retain_the_byte_budget_until_consumed_or_dropped() {
    let config = IrohConfig { mode: NetworkMode::Loopback, ..IrohConfig::default() };
    let host = IrohTransport::bind(&[81; 32], config.clone()).await.unwrap();
    let client = IrohTransport::bind(&[82; 32], config).await.unwrap();
    let ticket: EndpointTicket = host.route().parse().unwrap();
    let (outgoing, incoming) = tokio::join!(client.endpoint.connect(ticket.endpoint_addr().clone(), SESSION_ALPN), async {
        host.endpoint.accept().await.unwrap().await.unwrap()
    });
    let outgoing = outgoing.unwrap();
    let budget = Arc::new(Semaphore::new(4));
    let (tx, mut rx) = mpsc::channel(4);
    let mut queued = None;
    for attempt in 0..3 {
        if attempt == 2 {
            drop(queued.take());
            assert_eq!(budget.available_permits(), 4, "dropping a received frame returns its quota");
        }
        let write = async {
            let frame = Frame::new(Lane::Application, 1, 0, attempt, vec![91; 4]);
            let mut stream = outgoing.open_uni().await.unwrap();
            stream.write_all(&frame.header().encode().unwrap()).await.unwrap();
            stream.write_all(&frame.payload).await.unwrap();
            stream.finish().unwrap();
        };
        let read = async {
            let mut stream = incoming.accept_uni().await.unwrap();
            read_one(&mut stream, &tx, &budget).await
        };
        let (_, result) = tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(write, read) }).await.unwrap();
        if attempt == 1 {
            assert_eq!(result.unwrap_err(), "inbound backpressure");
        } else {
            result.unwrap();
            assert_eq!(budget.available_permits(), 0, "queued payloads must count against the byte bound");
            queued = Some(rx.recv().await.unwrap());
            assert_eq!(budget.available_permits(), 0, "receiving the queued value must retain its quota");
        }
    }
    drop(queued);
    assert_eq!(budget.available_permits(), 4);
    client.close().await;
    host.close().await;
}
