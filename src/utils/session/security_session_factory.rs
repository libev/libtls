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

use std::sync::Arc;
use std::time::Duration;

use rustls::server::ProducesTickets;

use crate::utils::TicketSecret;
use crate::utils::session::SecuritySession;

/// Builds the session tickets of a server with keys shared between servers.
///
/// Set the result of [`build`](Self::build) as the [`ticketer`](rustls::ServerConfig::ticketer) of every server that
/// should resume the sessions of the others, and give all of them the same keys with
/// [`set_ticket_secrets`](Self::set_ticket_secrets).
///
/// # Example
///
/// ```no_run
/// # use libev_tls::utils::{SecuritySessionFactory, TicketSecret};
/// # fn example(mut config: rustls::ServerConfig, name: [u8; 16], sign: [u8; 32], cipher: [u8; 32]) {
/// config.ticketer = SecuritySessionFactory::new()
///     .set_ticket_secrets(vec![TicketSecret::new(name, sign, cipher)])
///     .build();
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct SecuritySessionFactory {
    ticket_secrets: Vec<TicketSecret>,
    session_timeout: Duration,
}

impl SecuritySessionFactory {
    /// Creates a new factory without keys, which issues no tickets until
    /// [`set_ticket_secrets`](Self::set_ticket_secrets) is called.
    pub fn new() -> Self {
        Self {
            ticket_secrets: Vec::new(),
            session_timeout: Duration::from_secs(12 * 60 * 60),
        }
    }

    /// Sets the keys of the tickets. The first key encrypts new tickets, every key decrypts the tickets with its name.
    ///
    /// Keep the previous key after the first one until its tickets expired, so its sessions can still be resumed.
    /// An empty list disables the tickets.
    pub fn set_ticket_secrets(mut self, secrets: Vec<TicketSecret>) -> Self {
        self.ticket_secrets = secrets;
        self
    }

    /// Sets the timeout of the tickets, after which the clients no longer resume their sessions. The timeout is
    /// limited to `7` days.
    ///
    /// Default: `12` hours
    pub fn set_session_timeout(mut self, timeout: Duration) -> Self {
        self.session_timeout = timeout;
        self
    }

    /// Builds the tickets for the [`ticketer`](rustls::ServerConfig::ticketer) of a server.
    ///
    /// The tickets keep the keys they were built with. To replace the keys, build the tickets again and use them in a
    /// new configuration.
    pub fn build(&self) -> Arc<dyn ProducesTickets> {
        Arc::new(SecuritySession::new(
            self.ticket_secrets.clone(),
            self.session_timeout,
        ))
    }
}

impl Default for SecuritySessionFactory {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handle::tests::{
        TIMEOUT, accept_config, issuer, socket_accept_manager, socket_connect_manager,
    };
    use libev::SocketManager;
    use rcgen::{CertifiedIssuer, KeyPair};
    use rustls::server::NoServerSessionStorage;
    use std::net::SocketAddr;
    use std::sync::mpsc::{self, Receiver};

    fn socket_factory_manager(
        factory: &SecuritySessionFactory,
        issuer: &CertifiedIssuer<'static, KeyPair>,
    ) -> (SocketManager, SocketAddr) {
        let mut config = (*accept_config(issuer)).clone();
        config.ticketer = factory.build();
        config.session_storage = Arc::new(NoServerSessionStorage {});
        let (sender, _events) = mpsc::channel();
        socket_accept_manager(Arc::new(config), TIMEOUT, sender)
    }

    fn handshake_type(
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
    fn resume() {
        let issuer = issuer();
        let factory = SecuritySessionFactory::new()
            .set_ticket_secrets(vec![TicketSecret::new([1; 16], [2; 32], [3; 32])]);
        let (_first, first_address) = socket_factory_manager(&factory, &issuer);
        let (_second, second_address) = socket_factory_manager(&factory, &issuer);
        let (sender, events) = mpsc::channel();
        let client = socket_connect_manager(&issuer, b"ping".to_vec(), sender);

        assert_eq!(handshake_type(&client, first_address, &events), "Full");
        assert_eq!(handshake_type(&client, second_address, &events), "Resumed");
    }

    #[test]
    fn set_ticket_secrets() {
        let issuer = issuer();
        let previous = TicketSecret::new([4; 16], [5; 32], [6; 32]);
        let (_empty, empty_address) =
            socket_factory_manager(&SecuritySessionFactory::new(), &issuer);
        let factory = SecuritySessionFactory::new()
            .set_ticket_secrets(vec![TicketSecret::new([1; 16], [2; 32], [3; 32])]);
        let (_first, first_address) = socket_factory_manager(&factory, &issuer);
        let factory = SecuritySessionFactory::new().set_ticket_secrets(vec![previous.clone()]);
        let (_second, second_address) = socket_factory_manager(&factory, &issuer);
        let factory = SecuritySessionFactory::new()
            .set_ticket_secrets(vec![TicketSecret::new([7; 16], [8; 32], [9; 32]), previous]);
        let (_third, third_address) = socket_factory_manager(&factory, &issuer);
        let (sender, events) = mpsc::channel();
        let client = socket_connect_manager(&issuer, b"ping".to_vec(), sender);

        assert_eq!(handshake_type(&client, empty_address, &events), "Full");
        assert_eq!(handshake_type(&client, empty_address, &events), "Full");
        assert_eq!(handshake_type(&client, first_address, &events), "Full");
        assert_eq!(handshake_type(&client, second_address, &events), "Full");
        assert_eq!(handshake_type(&client, third_address, &events), "Resumed");
    }

    #[test]
    fn set_session_timeout() {
        let factory = SecuritySessionFactory::new();
        assert_eq!(factory.build().lifetime(), 12 * 60 * 60);
        let factory = factory.set_session_timeout(Duration::from_secs(60));
        assert_eq!(factory.build().lifetime(), 60);
        let factory = factory.set_session_timeout(Duration::MAX);
        assert_eq!(factory.build().lifetime(), 7 * 24 * 60 * 60);
    }
}
