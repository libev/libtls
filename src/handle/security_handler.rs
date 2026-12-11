/*
 * Copyright 2026 Ada Morgan, John Regan and the libev-tls contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use crate::events::{
    SecurityInactiveEvent, SecurityInvalidEvent, SecurityReadyEvent, SecurityShutdownEvent,
    SecurityUpgradeEvent,
};
use bytes::{BufMut, BytesMut};
use libev::entities::channel::middleman::BufferedChannel;
use libev::events::GenericEvent;
use libev::hooks::{EventListener, ListenerAdapter};
use rustls::Connection;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Handler that encrypts a channel with TLS 1.2 or 1.3.
///
/// Add it with [`add_event_listener_provider`](libev::DefaultSocketManagerBuilder::add_event_listener_provider)
/// before the listeners of the application, so it sits next to the socket and every channel gets its own session. The
/// next listeners get [`on_ready`](ListenerAdapter::on_ready) once the handshake is complete, with a
/// [`SecurityReadyEvent`] right before it, and then read and write plaintext. If the handshake fails they get a
/// [`SecurityInvalidEvent`] instead.
///
/// When a next listener closes the channel, a `close_notify` alert is sent before it. A `close_notify` alert from the
/// remote side fires a [`SecurityInactiveEvent`] and closes the channel, and a disconnect without it fires a
/// [`SecurityShutdownEvent`].
///
/// With [`set_upgrade_enabled`](Self::set_upgrade_enabled) the channel starts in plaintext, for protocols with
/// STARTTLS. The next listeners get [`on_ready`](ListenerAdapter::on_ready) right away, and the handshake starts once
/// one of them sends a [`SecurityUpgradeEvent`]. After the handshake only the [`SecurityReadyEvent`] fires.
#[derive(Debug)]
pub struct SecurityHandler {
    engine: Result<Connection, rustls::Error>,
    handshake_timeout: Duration,
    upgrade_enabled: bool,
    encrypted: bool,
    ready: Arc<AtomicBool>,
    expired: Arc<AtomicBool>,
}

impl SecurityHandler {
    /// Creates a new handler for the specified engine.
    ///
    /// The engine is a [`ClientConnection`](rustls::ClientConnection) or a
    /// [`ServerConnection`](rustls::ServerConnection), which decides the side of the session.
    pub fn new(engine: impl Into<Connection>) -> Self {
        Self {
            engine: Ok(engine.into()),
            handshake_timeout: DEFAULT_TIMEOUT,
            upgrade_enabled: false,
            encrypted: false,
            ready: Arc::default(),
            expired: Arc::default(),
        }
    }

    /// Sets the timeout of the handshake, after which the channel is closed. `0` disables it.
    ///
    /// Default: `10` seconds
    pub fn set_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// This value is the timeout of the handshake.
    ///
    /// Can be set using [`set_handshake_timeout`](Self::set_handshake_timeout).
    pub fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    /// Sets whether the channel starts in plaintext, until a next listener sends a [`SecurityUpgradeEvent`].
    ///
    /// Default: `false`
    pub fn set_upgrade_enabled(mut self, enable: bool) -> Self {
        self.upgrade_enabled = enable;
        self
    }

    /// Whether the channel starts in plaintext, until a next listener sends a [`SecurityUpgradeEvent`].
    ///
    /// Can be set using [`set_upgrade_enabled`](Self::set_upgrade_enabled).
    pub fn is_upgrade_enabled(&self) -> bool {
        self.upgrade_enabled
    }

    fn start_handshake(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
    ) -> io::Result<()> {
        self.encrypted = true;
        let engine = self
            .engine
            .as_mut()
            .map_err(|error| invalid(error.clone()))?;
        if !self.handshake_timeout.is_zero() {
            let (ready, expired) = (Arc::clone(&self.ready), Arc::clone(&self.expired));
            let thread_channel = channel.thread_channel().clone();
            let timer = move || {
                if !ready.load(Ordering::Acquire) {
                    expired.store(true, Ordering::Release);
                    thread_channel.close().ok();
                }
            };
            channel
                .socket_manager()
                .worker_pool()
                .provide()
                .schedule(self.handshake_timeout, timer)?;
        }
        flush(engine, channel)
    }

    fn error(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        error: rustls::Error,
    ) -> io::Result<()> {
        if let Ok(engine) = &mut self.engine {
            flush(engine, channel).ok();
        }
        self.engine = Err(error.clone());
        if self.ready.load(Ordering::Acquire) {
            return Err(invalid(error));
        }
        channel.on_generic_event(Box::new(SecurityInvalidEvent::new(invalid(error))));
        channel.close();
        Ok(())
    }

    fn unwrap(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        mut data: &[u8],
    ) -> io::Result<Option<(BytesMut, bool)>> {
        let mut text = BytesMut::new();
        let mut closed = false;
        while !data.is_empty() {
            let engine = self
                .engine
                .as_mut()
                .map_err(|error| invalid(error.clone()))?;
            if engine.read_tls(&mut data)? == 0 {
                break;
            }
            let state = match engine.process_new_packets() {
                Ok(state) => state,
                Err(error) => return self.error(channel, error).map(|_| None),
            };
            let start = text.len();
            text.resize(start + state.plaintext_bytes_to_read(), 0);
            engine.reader().read_exact(&mut text[start..])?;
            closed |= state.peer_has_closed();
        }
        let engine = self
            .engine
            .as_mut()
            .map_err(|error| invalid(error.clone()))?;
        flush(engine, channel)?;
        Ok(Some((text, closed)))
    }

    fn set_handshake_success(&mut self, channel: &mut BufferedChannel<BytesMut, BytesMut>) {
        let Ok(engine) = &self.engine else {
            return;
        };
        if !engine.is_handshaking() && !self.ready.swap(true, Ordering::AcqRel) {
            channel.on_generic_event(Box::new(SecurityReadyEvent::new(engine)));
            if !self.upgrade_enabled {
                channel.on_ready();
            }
        }
    }
}

impl EventListener<BytesMut, BytesMut> for SecurityHandler {
    async fn handle_event(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        event: Box<dyn GenericEvent>,
    ) -> io::Result<()> {
        if self.upgrade_enabled && !self.encrypted && event.is::<SecurityUpgradeEvent>() {
            self.start_handshake(channel)
        } else {
            channel.send_event(event)
        }
    }
}

impl ListenerAdapter<BytesMut, BytesMut> for SecurityHandler {
    async fn on_ready(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
    ) -> io::Result<()> {
        if self.upgrade_enabled {
            channel.on_ready();
            return Ok(());
        }
        self.start_handshake(channel)
    }

    async fn on_message_received(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        message: BytesMut,
    ) -> io::Result<()> {
        if !self.encrypted {
            channel.on_message_received(message);
            return Ok(());
        }
        let Some((text, closed)) = self.unwrap(channel, &message)? else {
            return Ok(());
        };
        self.set_handshake_success(channel);
        if !text.is_empty() {
            channel.on_message_received(text);
        }
        if closed {
            channel.on_generic_event(Box::new(SecurityInactiveEvent));
            self.close(channel).await?;
        }
        Ok(())
    }

    async fn on_channel_disconnect(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
    ) -> io::Result<()> {
        if let (true, Ok(engine)) = (self.encrypted, &mut self.engine) {
            if !self.ready.load(Ordering::Acquire) {
                let error = if self.expired.load(Ordering::Acquire) {
                    io::Error::new(io::ErrorKind::TimedOut, "handshake timed out")
                } else {
                    io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "disconnected during handshake",
                    )
                };
                channel.on_generic_event(Box::new(SecurityInvalidEvent::new(error)));
            } else if !engine
                .process_new_packets()
                .is_ok_and(|state| state.peer_has_closed())
            {
                let error = io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "disconnected without close_notify",
                );
                channel.on_generic_event(Box::new(SecurityShutdownEvent::new(error)));
            }
        }
        channel.on_channel_disconnect();
        Ok(())
    }

    async fn write(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        message: BytesMut,
    ) -> io::Result<()> {
        if !self.encrypted {
            return channel.write(message);
        }
        let engine = self
            .engine
            .as_mut()
            .map_err(|error| invalid(error.clone()))?;
        let mut data = &message[..];
        while !data.is_empty() {
            let length = engine.writer().write(data)?;
            if length == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            data = &data[length..];
            flush(engine, channel)?;
        }
        Ok(())
    }

    async fn close(&mut self, channel: &mut BufferedChannel<BytesMut, BytesMut>) -> io::Result<()> {
        if let (true, Ok(engine)) = (self.encrypted, &mut self.engine) {
            engine.send_close_notify();
            flush(engine, channel).ok();
        }
        channel.close();
        Ok(())
    }
}

fn flush(
    engine: &mut Connection,
    channel: &mut BufferedChannel<BytesMut, BytesMut>,
) -> io::Result<()> {
    let mut buffer = BytesMut::new();
    while engine.wants_write() {
        engine.write_tls(&mut (&mut buffer).writer())?;
    }
    if !buffer.is_empty() {
        channel.write(buffer)?;
        channel.flush();
    }
    Ok(())
}

fn invalid(error: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use libev::events::GenericEvent;
    use libev::{DefaultSocketManagerBuilder, SocketManager};
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
    use std::net::{SocketAddr, TcpStream};
    use std::sync::mpsc::{self, Sender};

    pub(crate) const TIMEOUT: Duration = Duration::from_secs(5);

    pub(crate) struct TestHandler {
        pub(crate) callback: Sender<String>,
        pub(crate) payload: Vec<u8>,
        pub(crate) received: Vec<u8>,
    }

    impl EventListener<BytesMut, BytesMut> for TestHandler {
        async fn on_generic_event(
            &mut self,
            _channel: &mut BufferedChannel<BytesMut, BytesMut>,
            event: Box<dyn GenericEvent>,
        ) -> io::Result<()> {
            self.callback.send(label(event)).ok();
            Ok(())
        }
    }

    impl ListenerAdapter<BytesMut, BytesMut> for TestHandler {
        async fn on_ready(
            &mut self,
            channel: &mut BufferedChannel<BytesMut, BytesMut>,
        ) -> io::Result<()> {
            if !self.payload.is_empty() {
                channel
                    .send_message(BytesMut::from(&self.payload[..]))
                    .await?;
            }
            Ok(())
        }

        async fn on_message_received(
            &mut self,
            channel: &mut BufferedChannel<BytesMut, BytesMut>,
            message: BytesMut,
        ) -> io::Result<()> {
            if self.payload.is_empty() {
                return channel.send_message(message).await;
            }
            self.received.extend_from_slice(&message);
            if self.received.len() >= self.payload.len() {
                let result = if self.received == self.payload {
                    "echo"
                } else {
                    "mismatch"
                };
                self.callback.send(result.to_owned()).ok();
                channel.close();
            }
            Ok(())
        }

        async fn write(
            &mut self,
            channel: &mut BufferedChannel<BytesMut, BytesMut>,
            message: BytesMut,
        ) -> io::Result<()> {
            channel.write(message)
        }
    }

    fn label(mut event: Box<dyn GenericEvent>) -> String {
        if let Some(event) = event.downcast_mut::<SecurityReadyEvent>() {
            format!(
                "ready {:?} {:?} {:?} {:?} {}",
                event.protocol(),
                event.handshake_type(),
                event.encrypt_group().map(|group| group.name()),
                event.host(),
                event.peer_certificates().len()
            )
        } else if event.is::<SecurityInactiveEvent>() {
            "inactive".to_owned()
        } else if let Some(event) = event.downcast_mut::<SecurityInvalidEvent>() {
            format!("invalid {:?}", event.error().kind())
        } else if let Some(event) = event.downcast_mut::<SecurityShutdownEvent>() {
            format!("shutdown {:?}", event.error().kind())
        } else {
            String::new()
        }
    }

    pub(crate) fn issuer() -> CertifiedIssuer<'static, KeyPair> {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
    }

    pub(crate) fn accept_config(issuer: &CertifiedIssuer<'static, KeyPair>) -> Arc<ServerConfig> {
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&key, issuer)
            .unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], key)
            .unwrap();
        Arc::new(config)
    }

    pub(crate) fn socket_accept_manager(
        config: Arc<ServerConfig>,
        handshake_timeout: Duration,
        callback: Sender<String>,
    ) -> (SocketManager, SocketAddr) {
        let manager = DefaultSocketManagerBuilder::new()
            .add_event_listener_provider(move || {
                let engine = ServerConnection::new(Arc::clone(&config)).unwrap();
                SecurityHandler::new(engine).set_handshake_timeout(handshake_timeout)
            })
            .add_event_listener_provider(move || TestHandler {
                callback: callback.clone(),
                payload: Vec::new(),
                received: Vec::new(),
            })
            .build()
            .unwrap();
        let address = manager.bind("127.0.0.1:0").unwrap();
        (manager, address)
    }

    pub(crate) fn socket_connect_manager(
        issuer: &CertifiedIssuer<'static, KeyPair>,
        payload: Vec<u8>,
        callback: Sender<String>,
    ) -> SocketManager {
        let mut roots = RootCertStore::empty();
        roots.add(issuer.der().clone()).unwrap();
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let config = Arc::new(config);
        DefaultSocketManagerBuilder::new()
            .add_event_listener_provider(move || {
                let host = ServerName::try_from("localhost").unwrap();
                SecurityHandler::new(ClientConnection::new(Arc::clone(&config), host).unwrap())
            })
            .add_event_listener_provider(move || TestHandler {
                callback: callback.clone(),
                payload: payload.clone(),
                received: Vec::new(),
            })
            .build()
            .unwrap()
    }

    #[test]
    fn echo() {
        let issuer = issuer();
        let (sender, server_events) = mpsc::channel();
        let (_server, address) =
            socket_accept_manager(accept_config(&issuer), DEFAULT_TIMEOUT, sender);
        let (sender, client_events) = mpsc::channel();
        let client = socket_connect_manager(&issuer, b"ping".to_vec(), sender);
        client.connect(address).unwrap();

        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "ready TLSv1_3 Full Some(X25519MLKEM768) None 1"
        );
        assert_eq!(client_events.recv_timeout(TIMEOUT).unwrap(), "echo");
        assert_eq!(
            server_events.recv_timeout(TIMEOUT).unwrap(),
            "ready TLSv1_3 Full Some(X25519MLKEM768) Some(\"localhost\") 0"
        );
        assert_eq!(server_events.recv_timeout(TIMEOUT).unwrap(), "inactive");
    }

    #[test]
    fn echo_large() {
        let issuer = issuer();
        let (sender, _server_events) = mpsc::channel();
        let (_server, address) =
            socket_accept_manager(accept_config(&issuer), DEFAULT_TIMEOUT, sender);
        let payload = (0..1024 * 1024).map(|index| (index % 251) as u8).collect();
        let (sender, client_events) = mpsc::channel();
        let client = socket_connect_manager(&issuer, payload, sender);
        client.connect(address).unwrap();

        assert!(
            client_events
                .recv_timeout(TIMEOUT)
                .unwrap()
                .starts_with("ready")
        );
        assert_eq!(client_events.recv_timeout(TIMEOUT).unwrap(), "echo");
    }

    #[test]
    fn unknown_issuer() {
        let (sender, _server_events) = mpsc::channel();
        let (_server, address) =
            socket_accept_manager(accept_config(&issuer()), DEFAULT_TIMEOUT, sender);
        let (sender, client_events) = mpsc::channel();
        let client = socket_connect_manager(&issuer(), b"ping".to_vec(), sender);
        client.connect(address).unwrap();

        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "invalid InvalidData"
        );
    }

    #[test]
    fn handshake_timeout() {
        let (sender, server_events) = mpsc::channel();
        let (_server, address) =
            socket_accept_manager(accept_config(&issuer()), Duration::from_millis(100), sender);
        let _stream = TcpStream::connect(address).unwrap();

        assert_eq!(
            server_events.recv_timeout(TIMEOUT).unwrap(),
            "invalid TimedOut"
        );
    }

    #[test]
    fn set_handshake_timeout() {
        let config = ClientConfig::builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let host = ServerName::try_from("localhost").unwrap();
        let handler = SecurityHandler::new(ClientConnection::new(Arc::new(config), host).unwrap());
        assert_eq!(handler.handshake_timeout(), DEFAULT_TIMEOUT);
        assert_eq!(
            handler
                .set_handshake_timeout(Duration::ZERO)
                .handshake_timeout(),
            Duration::ZERO
        );
    }

    struct UpgradeHandler {
        callback: Sender<String>,
        connect: bool,
    }

    impl EventListener<BytesMut, BytesMut> for UpgradeHandler {
        async fn on_generic_event(
            &mut self,
            channel: &mut BufferedChannel<BytesMut, BytesMut>,
            event: Box<dyn GenericEvent>,
        ) -> io::Result<()> {
            let label = label(event);
            if self.connect && label.starts_with("ready") {
                channel.send_message(BytesMut::from("ping")).await?;
            }
            self.callback.send(label).ok();
            Ok(())
        }
    }

    impl ListenerAdapter<BytesMut, BytesMut> for UpgradeHandler {
        async fn on_ready(
            &mut self,
            channel: &mut BufferedChannel<BytesMut, BytesMut>,
        ) -> io::Result<()> {
            if self.connect {
                channel.send_message(BytesMut::from("STARTTLS")).await?;
            }
            Ok(())
        }

        async fn on_message_received(
            &mut self,
            channel: &mut BufferedChannel<BytesMut, BytesMut>,
            message: BytesMut,
        ) -> io::Result<()> {
            match (self.connect, &message[..]) {
                (false, b"STARTTLS") => {
                    channel.send_message(BytesMut::from("OK")).await?;
                    channel.send_event(Box::new(SecurityUpgradeEvent))
                }
                (false, _) => channel.send_message(message).await,
                (true, b"OK") => channel.send_event(Box::new(SecurityUpgradeEvent)),
                (true, _) => {
                    self.callback
                        .send(String::from_utf8_lossy(&message).into_owned())
                        .ok();
                    channel.close();
                    Ok(())
                }
            }
        }

        async fn write(
            &mut self,
            channel: &mut BufferedChannel<BytesMut, BytesMut>,
            message: BytesMut,
        ) -> io::Result<()> {
            channel.write(message)
        }
    }

    #[test]
    fn upgrade() {
        let issuer = issuer();
        let config = accept_config(&issuer);
        let (sender, server_events) = mpsc::channel();
        let server = DefaultSocketManagerBuilder::new()
            .add_event_listener_provider(move || {
                let engine = ServerConnection::new(Arc::clone(&config)).unwrap();
                SecurityHandler::new(engine).set_upgrade_enabled(true)
            })
            .add_event_listener_provider(move || UpgradeHandler {
                callback: sender.clone(),
                connect: false,
            })
            .build()
            .unwrap();
        let address = server.bind("127.0.0.1:0").unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(issuer.der().clone()).unwrap();
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let config = Arc::new(config);
        let (sender, client_events) = mpsc::channel();
        let client = DefaultSocketManagerBuilder::new()
            .add_event_listener_provider(move || {
                let host = ServerName::try_from("localhost").unwrap();
                let engine = ClientConnection::new(Arc::clone(&config), host).unwrap();
                SecurityHandler::new(engine).set_upgrade_enabled(true)
            })
            .add_event_listener_provider(move || UpgradeHandler {
                callback: sender.clone(),
                connect: true,
            })
            .build()
            .unwrap();
        client.connect(address).unwrap();

        assert!(
            client_events
                .recv_timeout(TIMEOUT)
                .unwrap()
                .starts_with("ready")
        );
        assert_eq!(client_events.recv_timeout(TIMEOUT).unwrap(), "ping");
        assert!(
            server_events
                .recv_timeout(TIMEOUT)
                .unwrap()
                .starts_with("ready")
        );
    }

    #[test]
    fn set_upgrade_enabled() {
        let config = ClientConfig::builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let host = ServerName::try_from("localhost").unwrap();
        let handler = SecurityHandler::new(ClientConnection::new(Arc::new(config), host).unwrap());
        assert!(!handler.is_upgrade_enabled());
        assert!(handler.set_upgrade_enabled(true).is_upgrade_enabled());
    }
}
