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

use rustls::ServerConfig;
use std::io;
use std::sync::Arc;

/// Provides the configuration of a session for the name the client asked for, used by the
/// [`SecurityEndpointHandler`](crate::handle::SecurityEndpointHandler).
///
/// It runs on the thread of the channel, so it should not block. A slow lookup, like one from a database, can run on
/// another thread and complete a [`CompletableFuture`](libev::utils::concurrent::CompletableFuture) that is awaited
/// here. An error fails the handshake with a [`SecurityInvalidEvent`](crate::events::SecurityInvalidEvent).
///
/// ```no_run
/// # use libev_tls::handle::SecurityContextProvider;
/// # use rustls::ServerConfig;
/// # use std::collections::HashMap;
/// # use std::io;
/// # use std::sync::Arc;
/// struct Tenants {
///     contexts: HashMap<String, Arc<ServerConfig>>,
/// }
///
/// impl SecurityContextProvider for Tenants {
///     async fn provide(&self, host: Option<&str>) -> io::Result<Arc<ServerConfig>> {
///         host.and_then(|host| self.contexts.get(host))
///             .cloned()
///             .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown host"))
///     }
/// }
/// ```
#[allow(async_fn_in_trait)]
pub trait SecurityContextProvider: Send + 'static {
    /// Returns the configuration for the specified name the client asked for with SNI, or `None` if it sent no name.
    async fn provide(&self, host: Option<&str>) -> io::Result<Arc<ServerConfig>>;
}
