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
use std::io;

/// Indicates that the handshake failed. The channel is closed, and
/// [`on_ready`](libev::hooks::ListenerAdapter::on_ready) never comes.
#[derive(Debug)]
pub struct SecurityInvalidEvent {
    error: io::Error,
}

impl SecurityInvalidEvent {
    pub(crate) fn new(error: io::Error) -> Self {
        Self { error }
    }

    /// Returns the error that describes the failure: [`TimedOut`](io::ErrorKind::TimedOut) when the handshake took
    /// longer than the [`handshake_timeout`](crate::SecurityManager::handshake_timeout),
    /// [`UnexpectedEof`](io::ErrorKind::UnexpectedEof) when the remote side disconnected, and
    /// [`InvalidData`](io::ErrorKind::InvalidData) when the remote side violated the protocol.
    pub fn error(&self) -> &io::Error {
        &self.error
    }
}

impl GenericEvent for SecurityInvalidEvent {}
