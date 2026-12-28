// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! RFC 8656 stream transport. We only send indications, so the stream
//! consists of STUN messages and never switches to ChannelData framing.
use std::{io, net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

pub(super) struct RelayStream {
    tx: mpsc::Sender<Vec<u8>>,
    rx: Option<mpsc::Receiver<Vec<u8>>>,
}

async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut header = [0; 20];
    reader.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[2], header[3]]) as usize;
    if header[0] & 0xc0 != 0 || !len.is_multiple_of(4) || header[4..8] != super::STUN_MAGIC_COOKIE.to_be_bytes() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut packet = header.to_vec();
    packet.resize(20 + len, 0);
    reader.read_exact(&mut packet[20..]).await?;
    Ok(packet)
}

impl RelayStream {
    pub(super) async fn connect(addr: SocketAddr, host: &str, tls: bool) -> Option<Self> {
        let tcp = TcpStream::connect(addr).await.ok()?;
        tcp.set_nodelay(true).ok()?;
        if !tls {
            return Some(Self::pump(tcp));
        }
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder_with_provider(autoyou_connect_tls::provider())
            .with_safe_default_protocol_versions()
            .ok()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from(host.to_string()).ok()?;
        Some(Self::pump(TlsConnector::from(Arc::new(config)).connect(name, tcp).await.ok()?))
    }

    fn pump(stream: impl AsyncRead + AsyncWrite + Send + 'static) -> Self {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (tx, mut output) = mpsc::channel::<Vec<u8>>(128);
        let (input, rx) = mpsc::channel(128);
        tokio::spawn(async move {
            // Do not cancel read_exact on a concurrent write. This could
            // consume part of a header and desynchronize the stream.
            let reads = async {
                while let Ok(data) = read_frame(&mut reader).await {
                    if input.send(data).await.is_err() {
                        break;
                    }
                }
            };
            let writes = async {
                while let Some(data) = output.recv().await {
                    if writer.write_all(&data).await.is_err() {
                        break;
                    }
                }
            };
            tokio::select! {()=reads=>{},()=writes=>{},()=input.closed()=>{}}
        });
        Self { tx, rx: Some(rx) }
    }
    pub(super) fn route(&mut self, relay: SocketAddr, incoming: mpsc::Sender<(SocketAddr, Vec<u8>)>) {
        let Some(mut rx) = self.rx.take() else { return };
        tokio::spawn(async move {
            while let Some(packet) = rx.recv().await {
                if incoming.send((relay, packet)).await.is_err() {
                    return;
                }
            }
        });
    }
}

pub(super) async fn send(socket: &UdpSocket, addr: SocketAddr, stream: Option<&RelayStream>, data: &[u8]) -> Option<()> {
    if let Some(stream) = stream {
        stream.tx.try_send(data.to_vec()).ok()?;
    } else {
        socket.send_to(data, addr).await.ok()?;
    }
    Some(())
}
pub(super) async fn receive(
    socket: &UdpSocket,
    addr: SocketAddr,
    stream: Option<&mut RelayStream>,
    buf: &mut [u8],
) -> Option<usize> {
    if let Some(stream) = stream {
        let packet = stream.rx.as_mut()?.recv().await?;
        buf.get_mut(..packet.len())?.copy_from_slice(&packet);
        return Some(packet.len());
    }
    loop {
        let (n, sender) = socket.recv_from(buf).await.ok()?;
        if sender == addr {
            return Some(n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn frames_split_and_coalesced_messages() {
        let (client, mut server) = tokio::io::duplex(128);
        let mut stream = RelayStream::pump(client);
        let data = super::super::build_stun_message(1, &[0; 12], &[], None);
        server.write_all(&data[..7]).await.unwrap();
        stream.tx.send(data.clone()).await.unwrap();
        assert_eq!(read_frame(&mut server).await.unwrap(), data);
        server.write_all(&data[7..]).await.unwrap();
        server.write_all(&data).await.unwrap();
        for _ in 0..2 {
            assert_eq!(stream.rx.as_mut().unwrap().recv().await.unwrap(), data);
        }
    }
}
