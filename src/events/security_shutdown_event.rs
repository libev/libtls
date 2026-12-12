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

/// Indicates that the channel of a completed handshake was disconnected without a `close_notify` alert from the
/// remote side, so the data received may be truncated. This event is not fired if this side closed the channel first.
#[derive(Debug)]
pub struct SecurityShutdownEvent {
    error: io::Error,
}

impl SecurityShutdownEvent {
    pub(crate) fn new(error: io::Error) -> Self {
        Self { error }
    }

    /// Returns the error that describes the failure, [`UnexpectedEof`](io::ErrorKind::UnexpectedEof).
    pub fn error(&self) -> &io::Error {
        &self.error
    }
}

impl GenericEvent for SecurityShutdownEvent {}
