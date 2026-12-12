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

use libev::events::GenericEvent;
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::CertificateDer;
use rustls::{Connection, HandshakeKind, ProtocolVersion, SupportedCipherSuite};

/// Indicates that the handshake is complete, with the parameters of the session. This event is fired right before
/// [`on_ready`](libev::hooks::ListenerAdapter::on_ready) of the next listeners.
#[derive(Clone, Debug)]
pub struct SecurityReadyEvent {
    protocol: ProtocolVersion,
    cipher_suite: SupportedCipherSuite,
    encrypt_group: Option<&'static dyn SupportedKxGroup>,
    application_protocol: Option<Vec<u8>>,
    host: Option<String>,
    peer_certificates: Vec<CertificateDer<'static>>,
    handshake_type: HandshakeKind,
    secret_key: Option<Vec<u8>>,
}

impl SecurityReadyEvent {
    pub(crate) fn new(engine: &Connection, secret_key: Option<Vec<u8>>) -> Self {
        let host = match engine {
            Connection::Client(_) => None,
            Connection::Server(engine) => engine.server_name().map(str::to_owned),
        };
        Self {
            protocol: engine
                .protocol_version()
                .expect("protocol is negotiated by the handshake"),
            cipher_suite: engine
                .negotiated_cipher_suite()
                .expect("cipher suite is negotiated by the handshake"),
            encrypt_group: engine.negotiated_key_exchange_group(),
            application_protocol: engine.alpn_protocol().map(<[u8]>::to_vec),
            host,
            peer_certificates: engine.peer_certificates().unwrap_or_default().to_vec(),
            handshake_type: engine
                .handshake_kind()
                .expect("handshake type is known after the handshake"),
            secret_key,
        }
    }

    /// Returns the version of the protocol in use, TLS 1.2 or 1.3.
    pub fn protocol(&self) -> ProtocolVersion {
        self.protocol
    }

    /// Returns the cipher suite in use.
    pub fn cipher_suite(&self) -> SupportedCipherSuite {
        self.cipher_suite
    }

    /// Returns the group of the key exchange, or `None` for a TLS 1.2 session resumed without a key exchange.
    pub fn encrypt_group(&self) -> Option<&'static dyn SupportedKxGroup> {
        self.encrypt_group
    }

    /// Returns the application protocol chosen with ALPN, or `None` if none was chosen.
    pub fn application_protocol(&self) -> Option<&[u8]> {
        self.application_protocol.as_deref()
    }

    /// Returns the name of the server sent by the client with SNI. Always `None` on the client side.
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// Returns the certificate chain of the remote side, starting with its own certificate. Empty when the remote side
    /// sent none, for example a client without a certificate.
    pub fn peer_certificates(&self) -> &[CertificateDer<'static>] {
        &self.peer_certificates
    }

    /// Returns whether the handshake was full, full with a retry, or resumed a previous session.
    pub fn handshake_type(&self) -> HandshakeKind {
        self.handshake_type
    }

    /// Returns the secret key exported from the session ([RFC 5705](https://www.rfc-editor.org/rfc/rfc5705)), which
    /// both sides get the same, or `None` if it was not requested with
    /// [`set_secret_key`](crate::DefaultSecurityManagerBuilder::set_secret_key) or its length is `0`.
    pub fn secret_key(&self) -> Option<&[u8]> {
        self.secret_key.as_deref()
    }
}

impl GenericEvent for SecurityReadyEvent {}
