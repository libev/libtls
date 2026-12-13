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

use bytes::BytesMut;
use libev::DefaultSocketManagerBuilder;
use libev::ManagerBase;
use libev::entities::channel::concrete::ThreadChannel;
use libev::entities::channel::middleman::BufferedChannel;
use libev::events::GenericEvent;
use libev::hooks::{EventListener, ListenerAdapter};
use libev::requests::sockactions::SocketAction;
use libev_tls::DefaultSecurityManagerBuilder;
use libev_tls::events::{SecurityInvalidEvent, SecurityReadyEvent};
use libev_tls::handle::SecurityHandler;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use std::error::Error;
use std::sync::Arc;
use std::sync::mpsc::{self, Sender};
use std::{env, fs, io};

type Channel = BufferedChannel<BytesMut, BytesMut>;
type Thread = ThreadChannel<BytesMut, BytesMut>;

struct EchoClientExample {
    // Gets the channel once the handshake is complete, and None once it is disconnected
    ready: Sender<Option<Thread>>,
}

// The events of libev-tls are user defined events of libev. on_generic_event gets them
impl EventListener<BytesMut, BytesMut> for EchoClientExample {
    async fn on_generic_event(
        &mut self,
        channel: &mut Channel,
        mut event: Box<dyn GenericEvent>,
    ) -> io::Result<()> {
        if let Some(event) = event.downcast_mut::<SecurityReadyEvent>() {
            // Fired right before on_ready, once the handshake is complete
            println!(
                "Connected with {:?}, {:?} and {:?}",
                event.protocol(),
                event.cipher_suite().suite(),
                event.encrypt_group().map(|group| group.name())
            );
        } else if let Some(event) = event.downcast_mut::<SecurityInvalidEvent>() {
            // Fired instead of on_ready, the channel is closed right after it
            println!("Handshake failed: {}", event.error());
        } else {
            // Every other event is passed on to the next listener
            channel.on_generic_event(event);
        }
        Ok(())
    }
}

impl ListenerAdapter<BytesMut, BytesMut> for EchoClientExample {
    // Gets called once the handshake is complete, everything sent from here on is encrypted
    async fn on_ready(&mut self, channel: &mut Channel) -> io::Result<()> {
        self.ready.send(Some(channel.thread_channel().clone())).ok();
        Ok(())
    }

    // Gets called for every decrypted part of the answer of the server
    async fn on_message_received(
        &mut self,
        _channel: &mut Channel,
        message: BytesMut,
    ) -> io::Result<()> {
        print!("{}", String::from_utf8_lossy(&message));
        Ok(())
    }

    // Gets called once the connection is closed, or the handshake failed
    async fn on_channel_disconnect(&mut self, channel: &mut Channel) -> io::Result<()> {
        self.ready.send(None).ok();
        channel.on_channel_disconnect();
        Ok(())
    }

    // It handles every message sent by this listener, the handler encrypts it
    async fn write(&mut self, channel: &mut Channel, message: BytesMut) -> io::Result<()> {
        channel.write(message)
    }
}

// Sends every line of the input to the server of the other example, and prints its answers:
//   cargo run --example echo_client -- [address] [certificate.der]
//
// Start the server first, it writes the certificate this client trusts: cargo run --example echo_server
fn main() -> Result<(), Box<dyn Error>> {
    let address = env::args()
        .nth(1)
        .unwrap_or_else(|| String::from("127.0.0.1:8443"));
    let certificate = env::args()
        .nth(2)
        .unwrap_or_else(|| String::from("localhost.der"));

    // Trusts only the certificate of the server. Use the platform verifier to trust the roots of the operating system
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(fs::read(certificate)?))?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"echo".to_vec()];
    let config = Arc::new(config);

    let security = DefaultSecurityManagerBuilder::new().build();
    let (ready, channels) = mpsc::channel();
    let manager = DefaultSocketManagerBuilder::new()
        // The handler goes first, so it sees the channel before your listener does
        // Every channel needs its own session, so both are added with a provider
        // The certificate is checked against this name, and the server gets it with SNI
        // A new connection fails only if the config is invalid, so it fails on the first connect already
        .add_event_listener_provider(move || {
            let host = ServerName::try_from("localhost").unwrap();
            let engine = ClientConnection::new(Arc::clone(&config), host).expect("invalid config");
            SecurityHandler::new(engine, Arc::clone(&security))
        })
        .add_event_listener_provider(move || EchoClientExample {
            ready: ready.clone(),
        })
        .build()?;
    manager.connect(address)?.get()?;

    // Sends the lines from this thread until the input ends, then closes the session with a close_notify alert
    if let Ok(Some(channel)) = channels.recv() {
        for line in io::stdin().lines() {
            let message = format!("{}\n", line?);
            channel
                .send_message(BytesMut::from(message.as_bytes()))
                .complete()?;
        }
        channel.close()?;
        channels.recv().ok();
    }
    manager.shutdown();
    Ok(())
}
