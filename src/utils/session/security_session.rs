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

use std::time::Duration;

use rustls::server::ProducesTickets;

use crate::utils::TicketSecret;

const MAX_SESSION_TIMEOUT: u32 = 7 * 24 * 60 * 60;

#[derive(Debug)]
pub(crate) struct SecuritySession {
    ticket_secrets: Vec<TicketSecret>,
    session_timeout: u32,
}

impl SecuritySession {
    pub(crate) fn new(ticket_secrets: Vec<TicketSecret>, session_timeout: Duration) -> Self {
        let session_timeout = u32::try_from(session_timeout.as_secs()).unwrap_or(u32::MAX);
        Self {
            ticket_secrets,
            session_timeout: session_timeout.min(MAX_SESSION_TIMEOUT),
        }
    }

    #[expect(dead_code)]
    pub fn secrets(&self) -> &Vec<TicketSecret> {
        &self.ticket_secrets
    }

    #[expect(dead_code)]
    pub fn timeout(&self) -> u32 {
        self.session_timeout
    }
}

impl ProducesTickets for SecuritySession {
    fn enabled(&self) -> bool {
        !self.ticket_secrets.is_empty()
    }

    fn lifetime(&self) -> u32 {
        self.session_timeout
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.ticket_secrets.first()?.encrypt(plain)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.ticket_secrets
            .iter()
            .find(|secret| cipher.starts_with(&secret.name))?
            .decrypt(cipher)
    }
}
