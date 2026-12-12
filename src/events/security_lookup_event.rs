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

/// Indicates that a [`SecurityEndpointHandler`](crate::handle::SecurityEndpointHandler) selected the configuration of
/// the session for the name the client asked for. The handshake continues with it, and the
/// [`SecurityReadyEvent`](crate::events::SecurityReadyEvent) follows once it is complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityLookupEvent {
    host: Option<String>,
}

impl SecurityLookupEvent {
    pub(crate) fn new(host: Option<String>) -> Self {
        Self { host }
    }

    /// Returns the name the client asked for with SNI, or `None` if it sent no name.
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }
}

impl GenericEvent for SecurityLookupEvent {}
