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
use crate::events::{SecurityInvalidEvent, SecurityLookupEvent};
use crate::handle::security_handler::{invalid, schedule};
use crate::handle::{SecurityContextProvider, SecurityHandler};
use bytes::{Bytes, BytesMut};
use libev::entities::channel::middleman::BufferedChannel;
use libev::hooks::{EventListener, ListenerAdapter};
use libev::utils::FileUpload;
use libev::utils::concurrent::CompletableFuture;
use rustls::server::{AcceptedAlert, Acceptor};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::{fmt, future, io};

/// Implementation of [`ListenerAdapter`] which selects the configuration of a server session by the name the client
/// asks for.
///
/// It reads the `ClientHello` of the client and asks the specified [`SecurityContextProvider`] for the configuration
/// of the name sent with SNI. The next listeners get a [`SecurityLookupEvent`] once it is selected, and everything
/// after works like a [`SecurityHandler`] with the settings of the specified [`SecurityManager`]. If the provider fails
/// or the `ClientHello` is invalid, they get a [`SecurityInvalidEvent`] and the channel is closed.
///
/// The [`handshake_timeout`](SecurityManager::handshake_timeout) applies to the lookup and to the handshake after it.
/// It does not work together with [`set_upgrade_enabled`](crate::DefaultSecurityManagerBuilder::set_upgrade_enabled).
pub struct SecurityEndpointHandler<P> {
    provider: P,
    manager: Arc<SecurityManager>,
    acceptor: Option<Acceptor>,
    handler: Option<SecurityHandler>,
    ready: Arc<AtomicBool>,
    expired: CompletableFuture<()>,
}

impl<P: SecurityContextProvider> SecurityEndpointHandler<P> {
    /// Creates a new handler for the specified provider, with the settings of the specified [`SecurityManager`].
    pub fn new(provider: P, manager: Arc<SecurityManager>) -> Self {
        Self {
            provider,
            manager,
            acceptor: Some(Acceptor::default()),
            handler: None,
            ready: Arc::default(),
            expired: CompletableFuture::default(),
        }
    }

    /// The [`SecurityManager`] with the settings of this handler.
    pub fn security_manager(&self) -> &SecurityManager {
        &self.manager
    }

    fn error(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        error: io::Error,
        alert: Option<AcceptedAlert>,
    ) -> io::Result<()> {
        self.acceptor = None;
        self.ready.store(true, Ordering::Release);
        if let Some(mut alert) = alert {
            let mut buffer = Vec::new();
            alert.write_all(&mut buffer)?;
            if !buffer.is_empty() {
                channel.write(Bytes::from(buffer).into())?;
                channel.flush();
            }
        }
        channel.on_generic_event(Box::new(SecurityInvalidEvent::new(error)));
        channel.close();
        Ok(())
    }
}

impl<P> fmt::Debug for SecurityEndpointHandler<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecurityEndpointHandler")
            .field("manager", &self.manager)
            .field("handler", &self.handler)
            .finish()
    }
}

impl<P: SecurityContextProvider> EventListener<BytesMut, BytesMut> for SecurityEndpointHandler<P> {}

impl<P: SecurityContextProvider> ListenerAdapter<BytesMut, BytesMut>
    for SecurityEndpointHandler<P>
{
    async fn on_ready(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
    ) -> io::Result<()> {
        let expired = self.expired.clone();
        let expire = move || {
            expired.complete(());
        };
        schedule(channel, &self.manager, &self.ready, expire)
    }

    async fn on_message_received(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        message: BytesMut,
    ) -> io::Result<()> {
        if let Some(handler) = &mut self.handler {
            return handler.on_message_received(channel, message).await;
        }
        let Some(acceptor) = &mut self.acceptor else {
            return Ok(());
        };
        let mut data = &message[..];
        while !data.is_empty() {
            match acceptor.read_tls(&mut data) {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) => return self.error(channel, error, None),
            }
        }
        let accepted = match acceptor.accept() {
            Ok(None) => return Ok(()),
            Ok(Some(accepted)) => accepted,
            Err((error, alert)) => return self.error(channel, invalid(error), Some(alert)),
        };
        let host = accepted.client_hello().server_name().map(String::from);
        let result = {
            let mut provide = pin!(self.provider.provide(host.as_deref()));
            let mut expired = self.expired.clone();
            future::poll_fn(|context| match provide.as_mut().poll(context) {
                Poll::Ready(result) => Poll::Ready(result),
                Poll::Pending => Pin::new(&mut expired)
                    .poll(context)
                    .map(|_| Err(timed_out())),
            })
            .await
        };
        let config = match result {
            Ok(config) => config,
            Err(error) => return self.error(channel, error, None),
        };
        let engine = match accepted.into_connection(config) {
            Ok(engine) => engine,
            Err((error, alert)) => return self.error(channel, invalid(error), Some(alert)),
        };
        self.acceptor = None;
        self.ready.store(true, Ordering::Release);
        channel.on_generic_event(Box::new(SecurityLookupEvent::new(host)));
        let mut handler = SecurityHandler::new(engine, Arc::clone(&self.manager));
        handler.start_handshake(channel)?;
        self.handler = Some(handler);
        Ok(())
    }

    async fn on_channel_disconnect(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
    ) -> io::Result<()> {
        if let Some(handler) = &mut self.handler {
            return handler.on_channel_disconnect(channel).await;
        }
        if self.acceptor.is_some() {
            let error = if self.expired.is_done() {
                timed_out()
            } else {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "disconnected during handshake",
                )
            };
            channel.on_generic_event(Box::new(SecurityInvalidEvent::new(error)));
        }
        channel.on_channel_disconnect();
        Ok(())
    }

    async fn write(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        message: BytesMut,
    ) -> io::Result<()> {
        match &mut self.handler {
            Some(handler) => handler.write(channel, message).await,
            None => Err(io::ErrorKind::NotConnected.into()),
        }
    }

    async fn write_file(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        file: FileUpload,
    ) -> io::Result<()> {
        match &mut self.handler {
            Some(handler) => handler.write_file(channel, file).await,
            None => Err(io::ErrorKind::NotConnected.into()),
        }
    }

    async fn close(&mut self, channel: &mut BufferedChannel<BytesMut, BytesMut>) -> io::Result<()> {
        if let Some(handler) = &mut self.handler {
            return handler.close(channel).await;
        }
        channel.close();
        Ok(())
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "handshake timed out")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DefaultSecurityManagerBuilder;
    use crate::handle::tests::{
        TIMEOUT, TestHandler, accept_config, issuer, socket_connect_manager,
    };
    use libev::{DefaultSocketManagerBuilder, SocketManager};
    use rustls::ServerConfig;
    use std::collections::HashMap;
    use std::net::{SocketAddr, TcpStream};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::time::Duration;

    struct TestProvider {
        contexts: HashMap<&'static str, Arc<ServerConfig>>,
    }

    impl SecurityContextProvider for TestProvider {
        async fn provide(&self, host: Option<&str>) -> io::Result<Arc<ServerConfig>> {
            match host.and_then(|host| self.contexts.get(host)) {
                Some(config) => Ok(Arc::clone(config)),
                None if host == Some("pending") => std::future::pending().await,
                None => Err(io::ErrorKind::NotFound.into()),
            }
        }
    }

    fn socket_endpoint_manager(
        contexts: HashMap<&'static str, Arc<ServerConfig>>,
        handshake_timeout: Duration,
        callback: Sender<String>,
    ) -> (SocketManager, SocketAddr) {
        let contexts = Arc::new(contexts);
        let security = DefaultSecurityManagerBuilder::new()
            .set_handshake_timeout(handshake_timeout)
            .build();
        let manager = DefaultSocketManagerBuilder::new()
            .add_event_listener_provider(move || {
                let provider = TestProvider {
                    contexts: (*contexts).clone(),
                };
                SecurityEndpointHandler::new(provider, Arc::clone(&security))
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

    fn next(events: &Receiver<String>) -> String {
        events.recv_timeout(TIMEOUT).unwrap()
    }

    #[test]
    fn lookup() {
        let issuer = issuer();
        let contexts = HashMap::from([
            ("one.localhost", accept_config(&issuer, "one.localhost")),
            ("two.localhost", accept_config(&issuer, "two.localhost")),
        ]);
        let (sender, server_events) = mpsc::channel();
        let (_server, address) = socket_endpoint_manager(contexts, TIMEOUT, sender);
        for host in ["one.localhost", "two.localhost"] {
            let (sender, client_events) = mpsc::channel();
            let client = socket_connect_manager(&issuer, host, b"ping".to_vec(), sender);
            client.connect(address).unwrap();

            assert!(next(&client_events).starts_with("ready"));
            assert_eq!(next(&client_events), "echo");
            assert_eq!(next(&server_events), format!("lookup Some({host:?})"));
            assert!(next(&server_events).starts_with("ready"));
            assert_eq!(next(&server_events), "inactive");
        }
    }

    #[test]
    fn unknown() {
        let issuer = issuer();
        let (sender, server_events) = mpsc::channel();
        let (_server, address) = socket_endpoint_manager(HashMap::new(), TIMEOUT, sender);
        let (sender, client_events) = mpsc::channel();
        let client = socket_connect_manager(&issuer, "three.localhost", b"ping".to_vec(), sender);
        client.connect(address).unwrap();

        assert_eq!(next(&server_events), "invalid NotFound");
        assert!(next(&client_events).starts_with("invalid"));
    }

    #[test]
    fn timeout() {
        let issuer = issuer();
        let (sender, server_events) = mpsc::channel();
        let (_server, address) =
            socket_endpoint_manager(HashMap::new(), Duration::from_millis(100), sender);
        let _stream = TcpStream::connect(address).unwrap();

        assert_eq!(next(&server_events), "invalid TimedOut");

        let (sender, _client_events) = mpsc::channel();
        let client = socket_connect_manager(&issuer, "pending", b"ping".to_vec(), sender);
        client.connect(address).unwrap();

        assert_eq!(next(&server_events), "invalid TimedOut");
    }
}
