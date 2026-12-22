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

use crate::handle::SecurityHandler;
use bytes::BytesMut;
use libev::entities::channel::middleman::BufferedChannel;
use libev::hooks::{EventListener, ListenerAdapter};
use libev::utils::FileUpload;
use rustls::ContentType;
use std::io;

/// Implementation of [`ListenerAdapter`] which accepts TLS and plaintext connections on the same port.
///
/// The first byte of a connection decides it: a TLS handshake goes to the specified [`SecurityHandler`], and
/// everything else goes to the next listeners unchanged. A plaintext protocol that starts with `0x16` is taken for TLS.
///
/// The next listeners get [`on_ready`](ListenerAdapter::on_ready) once the first byte is received, or once the
/// handshake is complete for TLS, with a [`SecurityReadyEvent`](crate::events::SecurityReadyEvent) right before it.
#[derive(Debug)]
pub struct SecurityLookupHandler {
    handler: SecurityHandler,
    encrypted: Option<bool>,
}

impl SecurityLookupHandler {
    /// Creates a new lookup handler for the specified handler.
    pub fn new(handler: SecurityHandler) -> Self {
        Self {
            handler,
            encrypted: None,
        }
    }
}

impl EventListener<BytesMut, BytesMut> for SecurityLookupHandler {}

impl ListenerAdapter<BytesMut, BytesMut> for SecurityLookupHandler {
    async fn on_ready(
        &mut self,
        _channel: &mut BufferedChannel<BytesMut, BytesMut>,
    ) -> io::Result<()> {
        Ok(())
    }

    async fn on_message_received(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        message: BytesMut,
    ) -> io::Result<()> {
        let encrypted = match self.encrypted {
            Some(encrypted) => encrypted,
            None => {
                let Some(&first) = message.first() else {
                    return Ok(());
                };
                let encrypted = first == u8::from(ContentType::Handshake);
                self.encrypted = Some(encrypted);
                if encrypted {
                    self.handler.on_ready(channel).await?;
                } else {
                    channel.on_ready();
                }
                encrypted
            }
        };
        if encrypted {
            return self.handler.on_message_received(channel, message).await;
        }
        channel.on_message_received(message);
        Ok(())
    }

    async fn on_channel_disconnect(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
    ) -> io::Result<()> {
        if self.encrypted == Some(true) {
            return self.handler.on_channel_disconnect(channel).await;
        }
        channel.on_channel_disconnect();
        Ok(())
    }

    async fn write(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        message: BytesMut,
    ) -> io::Result<()> {
        if self.encrypted == Some(true) {
            return self.handler.write(channel, message).await;
        }
        channel.write(message)
    }

    async fn write_file(
        &mut self,
        channel: &mut BufferedChannel<BytesMut, BytesMut>,
        file: FileUpload,
    ) -> io::Result<()> {
        if self.encrypted == Some(true) {
            return self.handler.write_file(channel, file).await;
        }
        channel.write_file(file)
    }

    async fn close(&mut self, channel: &mut BufferedChannel<BytesMut, BytesMut>) -> io::Result<()> {
        if self.encrypted == Some(true) {
            return self.handler.close(channel).await;
        }
        channel.close();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DefaultSecurityManagerBuilder;
    use crate::handle::security_handler::tests::{
        TIMEOUT, TestHandler, accept_config, issuer, socket_connect_manager,
    };
    use libev::entities::channel::concrete::DetachedChannel;
    use libev::{DefaultSocketManagerBuilder, SocketManager};
    use rcgen::{CertifiedIssuer, KeyPair};
    use rustls::ServerConnection;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::mpsc::{self, Sender};

    fn socket_lookup_manager(
        issuer: &CertifiedIssuer<'static, KeyPair>,
        callback: Sender<String>,
    ) -> (SocketManager, SocketAddr) {
        let config = accept_config(issuer, "localhost");
        let security = DefaultSecurityManagerBuilder::new().build();
        let manager = DefaultSocketManagerBuilder::new()
            .add_event_listener_provider(move || {
                let engine = ServerConnection::new(Arc::clone(&config)).unwrap();
                SecurityLookupHandler::new(SecurityHandler::new(engine, Arc::clone(&security)))
            })
            .add_event_listener_provider(move || TestHandler {
                callback: callback.clone(),
                payload: Vec::new(),
                received: Vec::new(),
                ready: true,
            })
            .build()
            .unwrap();
        let address = manager.bind("127.0.0.1:0").unwrap();
        (manager, address)
    }

    #[test]
    fn secure() {
        let issuer = issuer();
        let (sender, server_events) = mpsc::channel();
        let (_server, address) = socket_lookup_manager(&issuer, sender);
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
    }

    #[test]
    fn plaintext() {
        let config = accept_config(&issuer(), "localhost");
        let security = DefaultSecurityManagerBuilder::new().build();
        let (sender, server_events) = mpsc::channel();
        for payload in [&b"plain"[..], b"a"] {
            let (config, security, callback) =
                (Arc::clone(&config), Arc::clone(&security), sender.clone());
            let builder = DefaultSocketManagerBuilder::new()
                .add_event_listener_provider(move || {
                    let engine = ServerConnection::new(Arc::clone(&config)).unwrap();
                    SecurityLookupHandler::new(SecurityHandler::new(engine, Arc::clone(&security)))
                })
                .add_event_listener_provider(move || TestHandler {
                    callback: callback.clone(),
                    payload: Vec::new(),
                    received: Vec::new(),
                    ready: true,
                });
            let mut channel = DetachedChannel::new(builder).unwrap();
            channel
                .on_message_received(BytesMut::from(payload))
                .unwrap();

            assert_eq!(channel.sent_messages().concat(), payload);
        }
        assert!(server_events.try_recv().is_err());
    }
}
