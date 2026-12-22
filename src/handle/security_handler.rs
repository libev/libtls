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

use crate::SecurityManager;
use crate::events::{
    SecurityInactiveEvent, SecurityInvalidEvent, SecurityReadyEvent, SecurityShutdownEvent,
    SecurityUpgradeEvent,
};
use bytes::{Bytes, BytesMut};
use libev::ManagerBase;
use libev::entities::channel::middleman::BufferedChannel;
use libev::events::GenericEvent;
use libev::hooks::{EventListener, ListenerAdapter};
use libev::utils::FileUpload;
use libev::utils::concurrent::CompletableFuture;
use rustls::Connection;
use std::io::{self, Read, Write};
use std::mem;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Implementation of [`ListenerAdapter`] which encrypts a channel with TLS 1.2 or 1.3.
///
/// Add it with [`add_event_listener_provider`](libev::DefaultSocketManagerBuilder::add_event_listener_provider)
/// before the listeners of the application, so it is next to the socket and every channel gets its own session. The
/// next listeners get [`on_ready`](ListenerAdapter::on_ready) once the handshake is complete, with a
/// [`SecurityReadyEvent`] right before it, and then read and write plaintext. If the handshake fails they get a
/// [`SecurityInvalidEvent`] instead.
///
/// When a next listener closes the channel, a `close_notify` alert is sent before it. A `close_notify` alert from the
/// remote side fires a [`SecurityInactiveEvent`] and closes the channel, and a disconnect without it fires a
/// [`SecurityShutdownEvent`], unless this side closed the channel first.
///
/// With [`set_upgrade_enabled`](crate::DefaultSecurityManagerBuilder::set_upgrade_enabled) the channel starts in
/// plaintext, for protocols with STARTTLS. The next listeners get [`on_ready`](ListenerAdapter::on_ready) immediately,
/// and the handshake starts once one of them sends a [`SecurityUpgradeEvent`]. After the handshake only the
/// [`SecurityReadyEvent`] fires.
///
/// Files sent with [`send_files`](BufferedChannel::send_files) can not be encrypted. Once the handshake started they
/// fail with [`Unsupported`](io::ErrorKind::Unsupported) and the channel is closed, before it they are sent unchanged.
///
/// With 0-RTT the next listeners get [`on_ready`](ListenerAdapter::on_ready) before the handshake is complete, and the
/// [`SecurityReadyEvent`] after it. A client with [`enable_early_data`](rustls::ClientConfig::enable_early_data) sends
/// the first messages as early data and sends them again if the server rejects them. A server with
/// [`max_early_data_size`](rustls::ServerConfig::max_early_data_size) passes the early data to the next listeners as
/// messages, which the client might replay. Servers only accept early data without a
/// [`ticketer`](rustls::ServerConfig::ticketer), so not together with
/// [`SecuritySessionFactory`](crate::utils::SecuritySessionFactory).
#[derive(Debug)]
pub struct SecurityHandler {
    engine: Result<Connection, rustls::Error>,
    manager: Arc<SecurityManager>,
    encrypted: bool,
    closed: bool,
    early_ready: bool,
    early_data: BytesMut,
    early_length: usize,
    ready: Arc<AtomicBool>,
    expired: Arc<AtomicBool>,
}

impl SecurityHandler {
    /// Creates a new handler for the specified connection, with the settings of the specified [`SecurityManager`].
    ///
    /// The connection is a [`ClientConnection`](rustls::ClientConnection) or a
    /// [`ServerConnection`](rustls::ServerConnection), which decides the side of the session.
    pub fn new(engine: impl Into<Connection>, manager: Arc<SecurityManager>) -> Self {
        Self {
            engine: Ok(engine.into()),
            manager,
            encrypted: false,
            closed: false,
            early_ready: false,
            early_data: BytesMut::new(),
            early_length: 0,
            ready: Arc::default(),
            expired: Arc::default(),
        }
    }

    /// The [`SecurityManager`] with the settings of this handler.
    pub fn security_manager(&self) -> &SecurityManager {
        &self.manager
    }

    pub(crate) fn start_handshake(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
    ) -> io::Result<()> {
        self.encrypted = true;
        let engine = self
            .engine
            .as_mut()
            .map_err(|error| invalid(error.clone()))?;
        let expired = Arc::clone(&self.expired);
        let expire = move || expired.store(true, Ordering::Release);
        schedule(channel, &self.manager, &self.ready, expire)?;
        flush(engine, channel)?;
        let early = match engine {
            Connection::Client(client) => client.early_data().is_some(),
            Connection::Server(_) => false,
        };
        if early && !self.manager.upgrade_enabled {
            self.early_ready = true;
            channel.on_ready();
        }
        Ok(())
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

    async fn unwrap(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        message: BytesMut,
    ) -> io::Result<Option<(BytesMut, bool)>> {
        let engine = self
            .engine
            .as_mut()
            .map_err(|error| invalid(error.clone()))?;
        let result = match &self.manager.callback_pool {
            Some(pool) if engine.is_handshaking() => {
                let Ok(mut engine) =
                    mem::replace(&mut self.engine, Err(rustls::Error::HandshakeNotComplete))
                else {
                    unreachable!("engine is checked above");
                };
                let future = CompletableFuture::new();
                let completer = future.clone();
                pool.provide().execute(move || {
                    let result = read_packets(&mut engine, &message);
                    completer.complete((engine, result));
                })?;
                let (engine, result) = future.await?;
                self.engine = Ok(engine);
                result?
            }
            _ => read_packets(engine, &message)?,
        };
        let (text, closed) = match result {
            Ok(result) => result,
            Err(error) => return self.error(channel, error).map(|_| None),
        };
        let engine = self
            .engine
            .as_mut()
            .map_err(|error| invalid(error.clone()))?;
        flush(engine, channel)?;
        Ok(Some((text, closed)))
    }

    fn set_handshake_success(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
    ) -> io::Result<()> {
        let Ok(engine) = &mut self.engine else {
            return Ok(());
        };
        if engine.is_handshaking() || self.ready.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let secret_key = self.manager.secret_key.as_ref().and_then(|secret| {
            engine
                .export_keying_material(
                    vec![0; secret.length],
                    &secret.label,
                    secret.context.as_deref(),
                )
                .ok()
        });
        channel.on_generic_event(Box::new(SecurityReadyEvent::new(engine, secret_key)));
        if !self.early_ready {
            if !self.manager.upgrade_enabled {
                channel.on_ready();
            }
            return Ok(());
        }
        let Connection::Client(client) = engine else {
            return Ok(());
        };
        let start = if client.is_early_data_accepted() {
            self.early_length
        } else {
            0
        };
        let data = mem::take(&mut self.early_data);
        write_text(engine, channel, &data[start..])
    }
}

impl EventListener<BytesMut, BytesMut> for SecurityHandler {
    async fn handle_event(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        event: Box<dyn GenericEvent>,
    ) -> io::Result<()> {
        if self.manager.upgrade_enabled && !self.encrypted && event.is::<SecurityUpgradeEvent>() {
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
        if self.manager.upgrade_enabled {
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
        let Some((text, closed)) = self.unwrap(channel, message).await? else {
            return Ok(());
        };
        self.set_handshake_success(channel)?;
        if !text.is_empty() {
            if !self.ready.load(Ordering::Acquire)
                && !self.early_ready
                && !self.manager.upgrade_enabled
            {
                self.early_ready = true;
                channel.on_ready();
            }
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
            } else if !self.closed
                && !engine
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
        if let (true, false, Connection::Client(client)) = (
            self.early_ready,
            self.ready.load(Ordering::Acquire),
            &mut *engine,
        ) {
            if self.early_data.len() == self.early_length {
                if let Some(mut early) = client.early_data() {
                    self.early_length += early.write(&message)?;
                }
            }
            self.early_data.extend_from_slice(&message);
            return flush(engine, channel);
        }
        write_text(engine, channel, &message)
    }

    async fn write_file(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        file: FileUpload,
    ) -> io::Result<()> {
        if self.encrypted {
            return Err(io::ErrorKind::Unsupported.into());
        }
        channel.write_file(file)
    }

    async fn close(&mut self, channel: &mut BufferedChannel<BytesMut, BytesMut>) -> io::Result<()> {
        self.closed = true;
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
    let mut buffer = Vec::new();
    while engine.wants_write() {
        engine.write_tls(&mut buffer)?;
    }
    if !buffer.is_empty() {
        channel.write(Bytes::from(buffer).into())?;
        channel.flush();
    }
    Ok(())
}

pub(crate) fn schedule(
    channel: &mut BufferedChannel<BytesMut, BytesMut>,
    manager: &SecurityManager,
    ready: &Arc<AtomicBool>,
    expire: impl FnOnce() + Send + 'static,
) -> io::Result<()> {
    if manager.handshake_timeout.is_zero() {
        return Ok(());
    }
    let ready = Arc::clone(ready);
    let thread_channel = channel.thread_channel().clone();
    let timer = move || {
        if !ready.load(Ordering::Acquire) {
            expire();
            thread_channel.close().ok();
        }
    };
    channel
        .manager()
        .worker_pool()
        .provide()
        .schedule(manager.handshake_timeout, timer)?;
    Ok(())
}

fn read_packets(
    engine: &mut Connection,
    mut data: &[u8],
) -> io::Result<Result<(BytesMut, bool), rustls::Error>> {
    let mut text = BytesMut::new();
    let mut closed = false;
    while !data.is_empty() {
        if engine.read_tls(&mut data)? == 0 {
            break;
        }
        let state = match engine.process_new_packets() {
            Ok(state) => state,
            Err(error) => return Ok(Err(error)),
        };
        if let Connection::Server(server) = &mut *engine {
            if let Some(mut early) = server.early_data() {
                let mut early_text = Vec::new();
                early.read_to_end(&mut early_text)?;
                text.extend_from_slice(&early_text);
            }
        }
        let start = text.len();
        text.resize(start + state.plaintext_bytes_to_read(), 0);
        engine.reader().read_exact(&mut text[start..])?;
        closed |= state.peer_has_closed();
    }
    Ok(Ok((text, closed)))
}

fn write_text(
    engine: &mut Connection,
    channel: &mut BufferedChannel<BytesMut, BytesMut>,
    mut data: &[u8],
) -> io::Result<()> {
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

pub(crate) fn invalid(error: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::DefaultSecurityManagerBuilder;
    use crate::events::SecurityLookupEvent;
    use libev::events::GenericEvent;
    use libev::requests::sockactions::SocketAction;
    use libev::utils::concurrent::ScheduledThreadPoolExecutor;
    use libev::{DefaultSocketManagerBuilder, SocketManager};
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
    use rustls::crypto::aws_lc_rs::default_provider;
    use rustls::crypto::aws_lc_rs::sign::any_supported_type;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
    use rustls::{
        ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
        SignatureAlgorithm, SignatureScheme,
    };
    use std::fs::{self, File};
    use std::net::{SocketAddr, TcpStream};
    use std::path::PathBuf;
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::thread::{self, ThreadId};
    use std::time::Duration;
    use std::{env, process};

    pub(crate) const TIMEOUT: Duration = Duration::from_secs(5);

    pub(crate) struct TestHandler {
        pub(crate) callback: Sender<String>,
        pub(crate) payload: Vec<u8>,
        pub(crate) received: Vec<u8>,
        pub(crate) ready: bool,
    }

    impl EventListener<BytesMut, BytesMut> for TestHandler {
        async fn on_generic_event(
            &mut self,
            _channel: &mut BufferedChannel<BytesMut, BytesMut>,
            event: Box<dyn GenericEvent>,
        ) -> io::Result<()> {
            let label = label(event);
            self.ready |= label.starts_with("ready");
            self.callback.send(label).ok();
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
                if !self.ready {
                    self.callback.send("early".to_owned()).ok();
                }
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
            let ready = format!(
                "ready {:?} {:?} {:?} {:?} {}",
                event.protocol(),
                event.handshake_type(),
                event.encrypt_group().map(|group| group.name()),
                event.host(),
                event.peer_certificates().len()
            );
            match event.secret_key() {
                Some(key) => format!("{ready} {key:?}"),
                None => ready,
            }
        } else if let Some(event) = event.downcast_mut::<SecurityLookupEvent>() {
            format!("lookup {:?}", event.host())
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

    pub(crate) fn accept_config(
        issuer: &CertifiedIssuer<'static, KeyPair>,
        host: &str,
    ) -> Arc<ServerConfig> {
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec![host.to_owned()])
            .unwrap()
            .signed_by(&key, issuer)
            .unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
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
        let security = DefaultSecurityManagerBuilder::new()
            .set_handshake_timeout(handshake_timeout)
            .build();
        let manager = DefaultSocketManagerBuilder::new()
            .add_event_listener_provider(move || {
                let engine = ServerConnection::new(Arc::clone(&config)).unwrap();
                SecurityHandler::new(engine, Arc::clone(&security))
            })
            .add_event_listener_provider(move || TestHandler {
                callback: callback.clone(),
                payload: Vec::new(),
                received: Vec::new(),
                ready: false,
            })
            .build()
            .unwrap();
        let address = manager.bind("127.0.0.1:0").unwrap();
        (manager, address)
    }

    pub(crate) fn socket_connect_manager(
        issuer: &CertifiedIssuer<'static, KeyPair>,
        host: &'static str,
        payload: Vec<u8>,
        callback: Sender<String>,
    ) -> SocketManager {
        let mut roots = RootCertStore::empty();
        roots.add(issuer.der().clone()).unwrap();
        let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let config = Arc::new(config);
        let security = DefaultSecurityManagerBuilder::new().build();
        DefaultSocketManagerBuilder::new()
            .add_event_listener_provider(move || {
                let host = ServerName::try_from(host).unwrap();
                let engine = ClientConnection::new(Arc::clone(&config), host).unwrap();
                SecurityHandler::new(engine, Arc::clone(&security))
            })
            .add_event_listener_provider(move || TestHandler {
                callback: callback.clone(),
                payload: payload.clone(),
                received: Vec::new(),
                ready: false,
            })
            .build()
            .unwrap()
    }

    pub(crate) fn handshake_type(
        client: &SocketManager,
        address: SocketAddr,
        events: &Receiver<String>,
    ) -> String {
        client.connect(address).unwrap();
        let ready = loop {
            let event = events.recv_timeout(TIMEOUT).unwrap();
            if event.starts_with("ready") {
                break event;
            }
        };
        assert_eq!(events.recv_timeout(TIMEOUT).unwrap(), "echo");
        ready.split(' ').nth(2).unwrap().to_owned()
    }

    #[test]
    fn echo() {
        let issuer = issuer();
        let (sender, server_events) = mpsc::channel();
        let (_server, address) =
            socket_accept_manager(accept_config(&issuer, "localhost"), TIMEOUT, sender);
        let (sender, client_events) = mpsc::channel();
        let client = socket_connect_manager(&issuer, "localhost", b"ping".to_vec(), sender);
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
        assert!(
            !client_events
                .recv_timeout(Duration::from_millis(500))
                .is_ok_and(|event| event.starts_with("shutdown"))
        );
    }

    #[test]
    fn echo_large() {
        let issuer = issuer();
        let (sender, _server_events) = mpsc::channel();
        let (_server, address) =
            socket_accept_manager(accept_config(&issuer, "localhost"), TIMEOUT, sender);
        let payload = (0..1024 * 1024).map(|index| (index % 251) as u8).collect();
        let (sender, client_events) = mpsc::channel();
        let client = socket_connect_manager(&issuer, "localhost", payload, sender);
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
    fn early_data() {
        let issuer = issuer();
        let early_config = || {
            let mut config = Arc::unwrap_or_clone(accept_config(&issuer, "localhost"));
            config.max_early_data_size = 1024;
            Arc::new(config)
        };
        let (sender, server_events) = mpsc::channel();
        let (_server, address) = socket_accept_manager(early_config(), TIMEOUT, sender);
        let (sender, rejected_events) = mpsc::channel();
        let (_rejected, rejected_address) = socket_accept_manager(early_config(), TIMEOUT, sender);

        let mut roots = RootCertStore::empty();
        roots.add(issuer.der().clone()).unwrap();
        let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.enable_early_data = true;
        let config = Arc::new(config);
        let security = DefaultSecurityManagerBuilder::new().build();
        let (sender, client_events) = mpsc::channel();
        let client = DefaultSocketManagerBuilder::new()
            .add_event_listener_provider(move || {
                let host = ServerName::try_from("localhost").unwrap();
                let engine = ClientConnection::new(Arc::clone(&config), host).unwrap();
                SecurityHandler::new(engine, Arc::clone(&security))
            })
            .add_event_listener_provider(move || TestHandler {
                callback: sender.clone(),
                payload: b"ping".to_vec(),
                received: Vec::new(),
                ready: false,
            })
            .build()
            .unwrap();

        assert_eq!(handshake_type(&client, address, &client_events), "Full");
        assert!(
            server_events
                .recv_timeout(TIMEOUT)
                .unwrap()
                .starts_with("ready")
        );
        assert_eq!(server_events.recv_timeout(TIMEOUT).unwrap(), "inactive");

        assert_eq!(handshake_type(&client, address, &client_events), "Resumed");
        assert_eq!(server_events.recv_timeout(TIMEOUT).unwrap(), "early");
        assert!(
            server_events
                .recv_timeout(TIMEOUT)
                .unwrap()
                .starts_with("ready")
        );

        assert_eq!(
            handshake_type(&client, rejected_address, &client_events),
            "Full"
        );
        assert!(
            rejected_events
                .recv_timeout(TIMEOUT)
                .unwrap()
                .starts_with("ready")
        );
    }

    #[test]
    fn secret_key() {
        let issuer = issuer();
        let config = accept_config(&issuer, "localhost");
        let security = DefaultSecurityManagerBuilder::new()
            .set_secret_key(b"EXPORTER-Channel-Binding".to_vec(), None, 32)
            .build();
        let server_security = Arc::clone(&security);
        let (sender, server_events) = mpsc::channel();
        let server = DefaultSocketManagerBuilder::new()
            .add_event_listener_provider(move || {
                let engine = ServerConnection::new(Arc::clone(&config)).unwrap();
                SecurityHandler::new(engine, Arc::clone(&server_security))
            })
            .add_event_listener_provider(move || TestHandler {
                callback: sender.clone(),
                payload: Vec::new(),
                received: Vec::new(),
                ready: false,
            })
            .build()
            .unwrap();
        let address = server.bind("127.0.0.1:0").unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(issuer.der().clone()).unwrap();
        let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let config = Arc::new(config);
        let (sender, client_events) = mpsc::channel();
        let client = DefaultSocketManagerBuilder::new()
            .add_event_listener_provider(move || {
                let host = ServerName::try_from("localhost").unwrap();
                let engine = ClientConnection::new(Arc::clone(&config), host).unwrap();
                SecurityHandler::new(engine, Arc::clone(&security))
            })
            .add_event_listener_provider(move || TestHandler {
                callback: sender.clone(),
                payload: b"ping".to_vec(),
                received: Vec::new(),
                ready: false,
            })
            .build()
            .unwrap();
        client.connect(address).unwrap();

        let client_ready = client_events.recv_timeout(TIMEOUT).unwrap();
        let server_ready = server_events.recv_timeout(TIMEOUT).unwrap();
        let client_key = client_ready.rsplit_once(" [").unwrap().1;
        let server_key = server_ready.rsplit_once(" [").unwrap().1;
        assert_eq!(client_key, server_key);
        assert_eq!(client_key.split(", ").count(), 32);
    }

    #[derive(Debug)]
    struct SlowSigningKey {
        key: Arc<dyn SigningKey>,
        thread: Sender<ThreadId>,
    }

    impl SigningKey for SlowSigningKey {
        fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
            let signer = self.key.choose_scheme(offered)?;
            Some(Box::new(SlowSigner {
                signer,
                thread: self.thread.clone(),
            }))
        }

        fn algorithm(&self) -> SignatureAlgorithm {
            self.key.algorithm()
        }
    }

    #[derive(Debug)]
    struct SlowSigner {
        signer: Box<dyn Signer>,
        thread: Sender<ThreadId>,
    }

    impl Signer for SlowSigner {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
            thread::sleep(Duration::from_millis(200));
            self.thread.send(thread::current().id()).ok();
            self.signer.sign(message)
        }

        fn scheme(&self) -> SignatureScheme {
            self.signer.scheme()
        }
    }

    #[test]
    fn callback_pool() {
        let issuer = issuer();
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let (sender, signer_threads) = mpsc::channel();
        let key = SlowSigningKey {
            key: any_supported_type(&key).unwrap(),
            thread: sender,
        };
        let key = CertifiedKey::new(vec![certificate.der().clone()], Arc::new(key));
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(key)));
        let config = Arc::new(config);

        let pool = ScheduledThreadPoolExecutor::new(1, 64).unwrap();
        let (sender, pool_threads) = mpsc::channel();
        pool.provide()
            .execute(move || {
                sender.send(thread::current().id()).ok();
            })
            .unwrap();
        let security = DefaultSecurityManagerBuilder::new()
            .set_callback_pool(pool)
            .build();
        let (sender, server_events) = mpsc::channel();
        let server = DefaultSocketManagerBuilder::new()
            .add_event_listener_provider(move || {
                let engine = ServerConnection::new(Arc::clone(&config)).unwrap();
                SecurityHandler::new(engine, Arc::clone(&security))
            })
            .add_event_listener_provider(move || TestHandler {
                callback: sender.clone(),
                payload: Vec::new(),
                received: Vec::new(),
                ready: false,
            })
            .build()
            .unwrap();
        let address = server.bind("127.0.0.1:0").unwrap();
        let (sender, client_events) = mpsc::channel();
        let client = socket_connect_manager(&issuer, "localhost", b"ping".to_vec(), sender);
        client.connect(address).unwrap();

        assert!(
            client_events
                .recv_timeout(TIMEOUT)
                .unwrap()
                .starts_with("ready")
        );
        assert_eq!(client_events.recv_timeout(TIMEOUT).unwrap(), "echo");
        assert!(
            server_events
                .recv_timeout(TIMEOUT)
                .unwrap()
                .starts_with("ready")
        );
        assert_eq!(
            signer_threads.recv_timeout(TIMEOUT).unwrap(),
            pool_threads.recv_timeout(TIMEOUT).unwrap()
        );
    }

    #[test]
    fn unknown_issuer() {
        let (sender, _server_events) = mpsc::channel();
        let (_server, address) =
            socket_accept_manager(accept_config(&issuer(), "localhost"), TIMEOUT, sender);
        let (sender, client_events) = mpsc::channel();
        let client = socket_connect_manager(&issuer(), "localhost", b"ping".to_vec(), sender);
        client.connect(address).unwrap();

        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "invalid InvalidData"
        );
    }

    #[test]
    fn handshake_timeout() {
        let (sender, server_events) = mpsc::channel();
        let (_server, address) = socket_accept_manager(
            accept_config(&issuer(), "localhost"),
            Duration::from_millis(100),
            sender,
        );
        let _stream = TcpStream::connect(address).unwrap();

        assert_eq!(
            server_events.recv_timeout(TIMEOUT).unwrap(),
            "invalid TimedOut"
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
        let config = accept_config(&issuer, "localhost");
        let (sender, server_events) = mpsc::channel();
        let security = DefaultSecurityManagerBuilder::new()
            .set_upgrade_enabled(true)
            .build();
        let server = DefaultSocketManagerBuilder::new()
            .add_event_listener_provider(move || {
                let engine = ServerConnection::new(Arc::clone(&config)).unwrap();
                SecurityHandler::new(engine, Arc::clone(&security))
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
        let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let config = Arc::new(config);
        let (sender, client_events) = mpsc::channel();
        let security = DefaultSecurityManagerBuilder::new()
            .set_upgrade_enabled(true)
            .build();
        let client = DefaultSocketManagerBuilder::new()
            .add_event_listener_provider(move || {
                let host = ServerName::try_from("localhost").unwrap();
                let engine = ClientConnection::new(Arc::clone(&config), host).unwrap();
                SecurityHandler::new(engine, Arc::clone(&security))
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

    struct FileHandler {
        callback: Sender<String>,
        path: PathBuf,
    }

    impl EventListener<BytesMut, BytesMut> for FileHandler {}

    impl ListenerAdapter<BytesMut, BytesMut> for FileHandler {
        async fn on_ready(
            &mut self,
            channel: &mut BufferedChannel<BytesMut, BytesMut>,
        ) -> io::Result<()> {
            let file = FileUpload::from_data(File::open(&self.path)?);
            let success = self.callback.clone();
            let failure = self.callback.clone();
            channel.send_files([file]).queue(
                move |()| {
                    success.send("file".to_owned()).ok();
                },
                move |error| {
                    failure.send(format!("file {:?}", error.kind())).ok();
                },
            )
        }

        async fn on_message_received(
            &mut self,
            _channel: &mut BufferedChannel<BytesMut, BytesMut>,
            _message: BytesMut,
        ) -> io::Result<()> {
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

    #[test]
    fn file() {
        let path = env::temp_dir().join(format!("libtls-file-{}", process::id()));
        fs::write(&path, b"ping").unwrap();
        let issuer = issuer();
        let (sender, server_events) = mpsc::channel();
        let (_server, address) =
            socket_accept_manager(accept_config(&issuer, "localhost"), TIMEOUT, sender);

        let mut roots = RootCertStore::empty();
        roots.add(issuer.der().clone()).unwrap();
        let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let config = Arc::new(config);
        let security = DefaultSecurityManagerBuilder::new().build();
        let (sender, client_events) = mpsc::channel();
        let file = path.clone();
        let client = DefaultSocketManagerBuilder::new()
            .add_event_listener_provider(move || {
                let host = ServerName::try_from("localhost").unwrap();
                let engine = ClientConnection::new(Arc::clone(&config), host).unwrap();
                SecurityHandler::new(engine, Arc::clone(&security))
            })
            .add_event_listener_provider(move || FileHandler {
                callback: sender.clone(),
                path: file.clone(),
            })
            .build()
            .unwrap();
        client.connect(address).unwrap();

        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "file Unsupported"
        );
        assert!(
            server_events
                .recv_timeout(TIMEOUT)
                .unwrap()
                .starts_with("ready")
        );
        assert!(
            !server_events
                .recv_timeout(Duration::from_millis(500))
                .is_ok_and(|event| event.starts_with("invalid"))
        );
        fs::remove_file(path).ok();
    }
}
