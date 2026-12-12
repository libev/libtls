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
use libev::entities::channel::middleman::BufferedChannel;
use libev::events::GenericEvent;
use libev::hooks::{EventListener, ListenerAdapter};
use libev_tls::DefaultSecurityManagerBuilder;
use libev_tls::events::{SecurityInvalidEvent, SecurityReadyEvent};
use libev_tls::handle::SecurityHandler;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use std::error::Error;
use std::sync::Arc;
use std::time::Duration;
use std::{env, fs, io, thread};

type Channel = BufferedChannel<BytesMut, BytesMut>;

struct EchoServerExample;

// The events of libev-tls are user defined events of libev. on_generic_event gets them
impl EventListener<BytesMut, BytesMut> for EchoServerExample {
    async fn on_generic_event(
        &mut self,
        channel: &mut Channel,
        mut event: Box<dyn GenericEvent>,
    ) -> io::Result<()> {
        if let Some(event) = event.downcast_mut::<SecurityReadyEvent>() {
            // The name the client asked for with SNI, and the protocol it agreed on with ALPN
            println!(
                "Client connected to {:?} with {:?}",
                event.host(),
                event.application_protocol().map(String::from_utf8_lossy)
            );
        } else if let Some(event) = event.downcast_mut::<SecurityInvalidEvent>() {
            // A client that failed the handshake or did not finish it in time
            println!("Client failed: {}", event.error());
        } else {
            channel.on_generic_event(event);
        }
        Ok(())
    }
}

impl ListenerAdapter<BytesMut, BytesMut> for EchoServerExample {
    // Gets called for every decrypted part of a message, and sends it back encrypted
    async fn on_message_received(
        &mut self,
        channel: &mut Channel,
        message: BytesMut,
    ) -> io::Result<()> {
        channel.send_message(message).await
    }

    // Gets called once the client closes the connection
    async fn on_channel_disconnect(&mut self, channel: &mut Channel) -> io::Result<()> {
        println!("Client disconnected");
        channel.on_channel_disconnect();
        Ok(())
    }

    // It handles every message sent by this listener, the handler encrypts it
    async fn write(&mut self, channel: &mut Channel, message: BytesMut) -> io::Result<()> {
        channel.write(message)
    }
}

// Runs a server that sends every message back:
//   cargo run --example echo_server -- [address]
//
// It writes its self-signed certificate to localhost.der, the other example trusts it:
//   cargo run --example echo_client
fn main() -> Result<(), Box<dyn Error>> {
    let address = env::args()
        .nth(1)
        .unwrap_or_else(|| String::from("127.0.0.1:8443"));

    // A certificate for localhost. A real server loads its chain and key with PemObject
    let generated = rcgen::generate_simple_self_signed(vec![String::from("localhost")])?;
    fs::write("localhost.der", generated.cert.der())?;
    let chain = vec![generated.cert.der().clone()];
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(
        generated.signing_key.serialize_der(),
    ));

    // Only clients that ask for the echo protocol with ALPN are accepted
    let mut config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    config.alpn_protocols = vec![b"echo".to_vec()];
    let config = Arc::new(config);
    // A client that does not finish the handshake within 5 seconds is disconnected
    let security = DefaultSecurityManagerBuilder::new()
        .set_handshake_timeout(Duration::from_secs(5))
        .build();
    let manager = DefaultSocketManagerBuilder::new()
        // The handler goes first, so it sees the channel before your listener does
        // Every channel needs its own session, so the handler is added with a provider
        // A new connection fails only if the config is invalid, so it fails on the first client already
        .add_event_listener_provider(move || {
            let engine = ServerConnection::new(Arc::clone(&config)).expect("invalid config");
            SecurityHandler::new(engine, Arc::clone(&security))
        })
        .add_event_listener_provider(|| EchoServerExample)
        .build()?;
    println!("Server listening on address: {}", manager.bind(address)?);

    // The socket manager runs on its own threads, so keep the main thread alive
    loop {
        thread::park();
    }
}
