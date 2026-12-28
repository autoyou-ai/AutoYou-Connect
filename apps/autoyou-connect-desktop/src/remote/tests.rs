// SPDX-License-Identifier: Apache-2.0

use super::*;
use autoyou_connect::{ConnectNode, Credentials, IrohConfig, NetworkMode, NodeOptions};
use autoyou_connect_app::{Platform, UiSettings, desktop::PixelRect};
use tokio::time::{sleep, timeout};

async fn node(label: &str) -> (Arc<Engine>, Arc<Remote>) {
    let base = std::env::var_os("AUTOYOU_TEST_ROOT").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = base.join(format!("connect-test-{label}-{}-{}-{sequence}", std::process::id(), autoyou_connect::wire::now_ms()));
    let mut opts = NodeOptions::named(label);
    opts.state_dir = Some(dir.clone());
    opts.network = IrohConfig { mode: NetworkMode::Loopback, ..Default::default() };
    opts.webrtc = autoyou_connect::webrtc::WebRtcConfig::loopback();
    let node = ConnectNode::start(opts).await.unwrap();
    let engine = Engine::new_with_network(node, dir, UiSettings::default(), Platform::default(), true);
    let remote = Remote::install(&engine);
    (engine, remote)
}

struct Pair {
    host: Arc<Engine>,
    guest: Arc<Engine>,
    producer: Arc<Remote>,
    viewer: Arc<Remote>,
    sender: PeerSession,
    id: u64,
}

impl Pair {
    async fn start(control: bool) -> Self {
        let (host, producer) = node("SyntheticHost").await;
        let (guest, viewer) = node("SyntheticViewer").await;
        if control {
            host.node.host().set_default_scopes(&[scope::MEDIA.into(), scope::CONTROL.into()]).unwrap();
        }
        let link = host.node.ticket(None).unwrap();
        let receiver = guest.node.join_quic(&link, &Credentials::none()).await.unwrap();
        let sender = timeout(Duration::from_secs(10), host.node.next_session()).await.unwrap().unwrap();
        guest.add(receiver);
        let id = host.add(sender.clone());
        Self { host, guest, producer, viewer, sender, id }
    }
    async fn close(self) {
        self.producer.stop();
        self.viewer.stop();
        self.guest.node.shutdown().await;
        self.host.node.shutdown().await;
        for node in [&self.guest, &self.host] {
            let _ = std::fs::remove_dir_all(&node.state_dir);
        }
    }
}

async fn until(ready: impl Fn() -> bool) {
    timeout(Duration::from_secs(6), async {
        while !ready() {
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("desktop condition timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_connections_use_the_newest_display_invitation() {
    let pair = Pair::start(false).await;
    let host_id = pair.host.node.endpoint_id();
    let receiver = pair.guest.node.reconnect(&host_id, &Credentials::none()).await.unwrap();
    let sender = timeout(Duration::from_secs(10), pair.host.node.next_session()).await.unwrap().unwrap();
    pair.guest.add(receiver);
    let latest = pair.host.add(sender.clone());
    let state = pair.host.state();
    let visits = state["visitors"].as_array().unwrap();
    assert_eq!(visits.len(), 1);
    assert_eq!(visits[0]["session"], latest);
    assert_eq!(pair.host.session_for(sender.remote_id()).unwrap().0, latest);
    let display = Display { id: 1, area: PixelRect { left: 0, top: 0, width: 320, height: 200 } };
    pair.producer.offer(latest, sender, display, false, false).unwrap();
    until(|| lock(&pair.viewer.0).is_some()).await;
    pair.producer.closed(pair.id);
    assert_eq!(pair.producer.local("status", &Value::Null).unwrap()["session"], latest);
    pair.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invitation_proves_neither_capture_consent_nor_control() {
    let pair = Pair::start(false).await;
    let display = Display { id: 1, area: PixelRect { left: 0, top: 0, width: 320, height: 200 } };
    assert!(pair.producer.offer(pair.id, pair.sender.clone(), display, true, false).is_err());
    let details = pair.producer.offer(pair.id, pair.sender.clone(), display, false, false).unwrap();
    until(|| lock(&pair.viewer.0).is_some()).await;
    let proposal = pair.viewer.local("status", &Value::Null).unwrap();
    assert_eq!(proposal["mode"], "invited");
    assert_eq!(proposal["peer"], pair.host.node.endpoint_id());
    assert_eq!(details["source"], proposal["source"]);
    assert!(pair.producer.local("fullscreen", &details).is_err());
    assert!(pair.viewer.local("fullscreen", &proposal).is_err());
    let mut invalid = proposal.clone();
    invalid["session"] = json!(123456789);
    assert!(pair.viewer.local("accept", &invalid).is_err());
    assert!(pair.viewer.send_input(&proposal).await.is_err());
    let mut ack = lock(&pair.viewer.0).as_ref().unwrap().signal("accept");
    ack.payload.insert("control".into(), Value::Bool(true));
    pair.producer.message(pair.id + 1, &pair.sender, &ack);
    assert_eq!(pair.producer.local("status", &Value::Null).unwrap()["mode"], "offering");
    pair.viewer.local("stop", &proposal).unwrap();
    until(|| lock(&pair.producer.0).is_none()).await;
    assert!(pair.viewer.local("accept", &proposal).is_err());
    pair.close().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "Run scripts/test_desktop_x11.sh on a disposable Xvfb display"]
async fn private_display_round_trip() {
    use x11rb::{connection::Connection, protocol::xproto::*};
    let expected = std::env::var("AUTOYOU_TEST_DISPLAY").unwrap();
    assert!(expected.starts_with(':') && expected[1..].parse::<u32>().is_ok_and(|v| v >= 90));
    assert_eq!(std::env::var("DISPLAY").unwrap(), expected);
    let root = std::env::var("AUTOYOU_TEST_ROOT").unwrap();
    assert!(std::path::Path::new(&root).join("private-xvfb").is_file());
    let (x, idx) = x11rb::connect(None).unwrap();
    let screen = &x.setup().roots[idx];
    assert_eq!((screen.width_in_pixels, screen.height_in_pixels), (640, 480));
    let win = x.generate_id().unwrap();
    x.create_window(
        0,
        win,
        screen.root,
        0,
        0,
        640,
        480,
        0,
        WindowClass::INPUT_OUTPUT,
        0,
        &CreateWindowAux::new().background_pixel(0x315f97u32).event_mask(EventMask::KEY_PRESS | EventMask::KEY_RELEASE),
    )
    .unwrap()
    .check()
    .unwrap();
    x.map_window(win).unwrap().check().unwrap();
    x.set_input_focus(InputFocus::PARENT, win, 0u32).unwrap().check().unwrap();
    let display = capture::displays().unwrap()[0];
    let pair = Pair::start(true).await;
    pair.producer.offer(pair.id, pair.sender.clone(), display, true, false).unwrap();
    until(|| lock(&pair.viewer.0).is_some()).await;
    let mut body = pair.viewer.local("status", &Value::Null).unwrap();
    let source = body["source"].as_str().unwrap().to_owned();
    let session = body["session"].as_u64().unwrap();
    assert!(pair.viewer.frame(session, &source).is_empty());
    pair.viewer.local("accept", &body).unwrap();
    assert!(pair.viewer.local("fullscreen", &body).is_ok());
    let mut stale = body.clone();
    stale["source"] = json!("wrong");
    assert!(pair.viewer.local("fullscreen", &stale).is_err());
    assert!(pair.producer.local("fullscreen", &body).is_err());
    until(|| lock(&pair.viewer.0).as_ref().is_some_and(|active| !active.latest.is_empty())).await;
    assert!(pair.viewer.frame(session + 1, &source).is_empty());
    assert!(pair.viewer.frame(session, "wrong").is_empty());
    let jpeg = pair.viewer.frame(session, &source);
    assert!(capture::valid_frame(&jpeg, 640, 480));
    std::fs::write(std::path::Path::new(&root).join("received.jpg"), jpeg).unwrap();
    let pointer = || x.query_pointer(screen.root).unwrap().reply().unwrap();
    let shift = u16::from(KeyButMask::SHIFT);
    let left = u16::from(KeyButMask::BUTTON1);
    for event in [
        json!({"event":"remote_desktop_control","action":"start","fullscreen":true}),
        json!({"event":"remote_desktop_input","input_type":"button","button":"left","phase":"down","x":0.25,"y":0.75}),
        json!({"event":"remote_desktop_keyboard","action":"key","key":"Shift","phase":"down"}),
    ] {
        body["input"] = event;
        pair.viewer.send_input(&body).await.unwrap();
    }
    until(|| u16::from(pointer().mask) & (shift | left) == (shift | left)).await;
    assert_eq!((pointer().root_x, pointer().root_y), (160, 359));
    body["input"] = json!({"event":"remote_desktop_keyboard","action":"hide"});
    pair.viewer.send_input(&body).await.unwrap();
    until(|| u16::from(pointer().mask) & (shift | left) == left).await;
    body["input"] = json!({"event":"remote_desktop_keyboard","action":"input","text":"synthetic"});
    pair.viewer.send_input(&body).await.unwrap();
    let mut keys = 0;
    timeout(Duration::from_secs(4), async {
        while keys < 10 {
            if let Some(x11rb::protocol::Event::KeyPress(_)) = x.poll_for_event().unwrap() {
                keys += 1;
            } else {
                sleep(Duration::from_millis(10)).await;
            }
        }
    })
    .await
    .unwrap();
    pair.sender.close("test disconnect during drag");
    until(|| u16::from(pointer().mask) & (shift | left) == 0).await;
    until(|| lock(&pair.producer.0).is_none() && lock(&pair.viewer.0).is_none()).await;
    assert!(pair.viewer.send_input(&body).await.is_err());
    pair.close().await;
}
